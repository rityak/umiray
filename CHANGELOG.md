# Changelog

The version comes from `package.json`, is mirrored in `Cargo.toml`, and appears in
the subscription User-Agent as `umiray/<version>`.

## 1.15.0

### New

- Add an isolated Linux `ServiceNetwork` worker (root-owned `cgroup v2` with closed `SO_PEERCRED` abstract Unix IPC and temporary `nftables` `socket cgroupv2` allowance only while Kill Switch is disconnected/connecting) plus an optional Linux Kill Switch toggle to allow Umiray service traffic (subscriptions, rule lists, core binaries, geo lookups, and app updates) while keeping user traffic and system DNS blocked and routing service downloads through the VPN once connected.
- Add client-internal RFC 8484 Quad9 DNS-over-HTTPS over pinned IPs with TLS hostname verification and private `/etc/hosts` + `/etc/nsswitch.conf` bind-mounts inside the embedded QuickDive (QD) mount namespace so domain-based QD entry nodes connect reliably even when Kill Switch blocks system DNS.
- Add Hyprland floating window placement support (0.57+ Lua IPC with classic `setfloating`/`settiled` fallback) alongside niri under the unified floating window setting, with centered initial sizing and restore-from-tray reapplication.

### Fixes

- Wait asynchronously up to 15 seconds for Linux D-Bus `StatusNotifierWatcher` readiness on `--autostart` without caching negative tray checks, cancel the wait if the window is manually opened, and route the minimize action through compositor-aware tray/window behavior.
- Bound startup autoconnect retries with exponential backoff (up to 120 seconds, then waiting for network changes), skip retries on authentication/subscription/integrity errors, cancel cleanly on manual disconnect or engine switch, verify `qd0` readiness without falling back from QD to Miray, and skip restarting `qd-client.service` during OS shutdown.

Install from this release's assets:
- Windows x64: `umiray_1.15.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.15.0_amd64.deb` (`sudo apt install ./umiray_1.15.0_amd64.deb`)
- Fedora: `umiray-1.15.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.15.0-1.x86_64.rpm`)
- Arch: `umiray-bin-1.15.0-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.15.0-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.15.0_aarch64.dmg`

Existing installations update from within the client.

## 1.14.1

### Fixes

- Remove duplicate "Kill Switch is blocking internet" text from the Connection hero when disconnected with Kill Switch active, keeping the single status indicator in the header and retaining only the compact "Turn off Kill Switch" button alongside the route description.

Install from this release's assets:
- Windows x64: `umiray_1.14.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.14.1_amd64.deb` (`sudo apt install ./umiray_1.14.1_amd64.deb`)
- Fedora: `umiray-1.14.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.14.1-1.x86_64.rpm`)
- Arch: `umiray-bin-1.14.1-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.14.1-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.14.1_aarch64.dmg`

Existing installations update from within the client.

## 1.14.0

### New

- Rework Kill Switch into a permanent firewall lifecycle: once enabled (with explicit confirmation for existing users), internet stays blocked across manual disconnects, core crashes, core switching, and full application exit — plus across reboots on Linux via `umiray-killswitch.service` and `nftables` (and through Windows Firewall default outbound block on Windows; on macOS the `com.umiray` PF anchor persists across exit until reboot).
- Show live OS-verified Kill Switch status in the header, tray menu, and Settings with Connect, Verify, and Turn Off actions, explicit LAN access and Linux QD node-access toggles, quit confirmation while permanent Kill Switch is active, and an emergency `umiray --killswitch-off` CLI unlock.
- Hold native QuickDive (QD) ownership for the lifetime of the Umiray session: pause an active native QD client or `qd-client.service` on startup, keep ownership across disconnects and core switches, restore `qd-client.service` cleanly on full exit, and reclaim it automatically on crash via Linux broker EOF cleanup and a transient `systemd` watcher.

### Fixes

- Require TUN mode whenever Kill Switch is active (preventing silent switches to System or Local Proxy) and enforce fail-closed verification of live OS firewall rules before reporting protection as active.
- Fix macOS PF Kill Switch verification and rule loading: preserve Unix line endings from `osascript` (`without altering line endings`), accept canonical `pfctl -sr` output (`block drop`, `flags S/SA keep state`, `user = 0`, expanded `domain`/`domain-s` DNS/DoT rules), verify `anchor "com.umiray"` in the main ruleset, pre-validate with `pfctl -nf`, and flush PF states (`pfctl -Fs`) when entering blocked or transition states with stateless `lo0`.
- Fix Windows Firewall Kill Switch `-RemotePort` array quoting, require elevation before applying or releasing rules, verify all enabled LAN rules, and ensure Linux `nftables` canonical verification and uninstall scripts clean up systemd boot units and native QD ownership files.

Install from this release's assets:
- Windows x64: `umiray_1.14.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.14.0_amd64.deb` (`sudo apt install ./umiray_1.14.0_amd64.deb`)
- Fedora: `umiray-1.14.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.14.0-1.x86_64.rpm`)
- Arch: `umiray-bin-1.14.0-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.14.0-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.14.0_aarch64.dmg`

Existing installations update from within the client.

## 1.13.5

### New

- Add 12 built-in service routing bundles ported from qd and adapted for mihomo/miray (`DOMAIN-REGEX`, `IP-CIDR`/`IP-CIDR6,no-resolve`, `GEOIP,RU,DIRECT,no-resolve`) directly in the main Routing view with icons, service descriptions, per-bundle exit selectors, and expandable rule breakdowns; remove the legacy ad-blocking ruleset in favor of filtering DNS.
- Detect standalone native qd clients on Linux and Windows and offer a one-click banner to close them; separate the qd core toggle into a dedicated "Cores" settings group and allow YAML Code mode regardless of the selected core.
- Add domain routing rules in qd Routes (with IDN punycode normalization and CIDR/IP validation) and active TCP connection counts in the process picker via `procs-core`.

### Fixes

- Validate full `qd://` URIs (userinfo percent-escapes, host, IPv6, port, path, `k`, `alt`, fragment) before downloading, holding, importing, or replacing a subscription, and take a WAL-consistent SQLite snapshot of `client.db` via `VACUUM INTO` before `reset(true)` so failed replacements restore the previous subscription, settings, and rules intact (opening snapshot handles with write access for Windows `FlushFileBuffers`).
- Align `.qdr` pre-validation with qd (`CleanDomain` dot check, strict per-section roles forbidding empty roles on processes/domains, raw base64url, 1 MiB deflate limit, pre-read 512 KiB size cap) and persist validated `.qdr` backups in `umiray.db` bound to the subscription fingerprint with post-restore GET verification and privacy-aware structured diffs.
- Serialize qd routing mutations, imports, restores, and GET refreshes in both the UI and Rust (`routing_lock`), preventing stale section writes while post-import/post-restore GET is pending and locking editing read-only until reloaded on sync failure.
- Separate qd tunnel failures (`state.failed`), client update errors, initial unreachable checks (`lastRefresh=0`), ambiguous errors, and confirmed provider refusals; keep read/poll/import paths from killing external qd clients.
- Mask both current and pending subscription labels dynamically in private mode across pending-conflict banners, dialogs, and logs, and preserve qd binary/database access when import state confirmation returns unknown (`None`) with a check-status action.

Install from this release's assets:
- Windows x64: `umiray_1.13.5_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.13.5_amd64.deb` (`sudo apt install ./umiray_1.13.5_amd64.deb`)
- Fedora: `umiray-1.13.5-1.x86_64.rpm` (`sudo dnf install ./umiray-1.13.5-1.x86_64.rpm`)
- Arch: `umiray-bin-1.13.5-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.13.5-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.13.5_aarch64.dmg`

Existing installations update from within the client.

## 1.13.3

### New

- Automatically take over standalone or orphaned QuickDive clients on connect without extra password/UAC prompts: stop active `qd-client.service` and `/run/qd-client.lock` holders inside the Linux broker, and signal `Global\qdClientQuit` (with executable fallback) on Windows.
- Support confirmed bidirectional live switching between mihomo/miray and QuickDive (`core_switch`) under a firewall transition lock when Kill Switch is enabled, preventing real-IP leaks across disconnects, rolling back on start failure, and showing an explicit Unlock control if Kill Switch holds the network blocked fail-closed.
- Support continuous Linux Kill Switch protection for QuickDive via `qd0` and `SO_MARK 0x5d71`, while keeping UI hints explicit that Windows WinDivert supports transition-only Kill Switch protection.

### Fixes

- Stop repeated Linux polkit password prompts (`org.freedesktop.resolve1.flush-caches`) from unprivileged QuickDive and mihomo/miray by clearing `PATH` alongside `DBUS_SYSTEM_BUS_ADDRESS` (blocking systemd 256+ Varlink `resolvectl` and `nft` fallbacks) and isolating unprivileged QD `XDG_RUNTIME_DIR`.
- Sweep stale owned QD helper processes before launching a new privileged session, wait briefly for `--helper-proxy` exit codes 126/127 so polkit denials are never masked, and replace the raw `another qd client is already running` message with an actionable hint naming `qd-client.service` when active.
- Delay `--autostart` connection on Linux when permanent polkit access is off so the desktop polkit agent can start first, offer one-click permanent polkit access via the Linux banner, and wait for `polkitd` rule reload before updating the settings switch.

## 1.13.1

### Fixes

- Fix QuickDive (QD) startup on Linux release builds where the binary path collided with the `qd/` state directory (`os error 17`), and automatically migrate an existing colliding binary from v1.13.0 to `qd-client`.
- Roll back a fresh QD download if importing the pasted `qd://` link fails, so QD stays disabled by default until installed cleanly.
- Automatically remove references to deleted custom groups from other groups, routing presets (`rules`, `rule-sets`, `ready`, `MATCH`), and saved selection/icons, and list affected groups and presets in the delete confirmation dialog.

## 1.13.0

### New

- Use QuickDive (QD) on Linux x86-64 as well as Windows x64. Add a `qd://` link in Sources to download the verified QD v0.4.5-alpha build. On Linux you can view the subscription and routes without administrator access.
- Inspect QD domain rules in Routes. The import dialog lists the rules a `.qdr` file will replace.

### Changes

- Disconnect the current core before switching between mihomo and QD. The client Kill Switch covers mihomo in TUN mode only. It does not cover QD or the gap between connections.
- Linux now asks for polkit approval when a network operation first needs it. Approval lasts until you quit Umiray. The installed system package offers a separate, optional permission for future sessions of your local user.
- Replacing a QD subscription requires explicit removal of the current one. Removal also clears QD settings and routes. Resetting Umiray keeps the QD database and cancels pending imports.

### Fixes

- Verify the QD executable before privileged launch on Linux and preserve committed SQLite transactions when recovering write access.
- Keep existing service bundle assignments and inherited application routes when editing another rule. Allow repeated changes to the subscription refresh interval.
- Show when QD stops responding and keep retry and disconnect available. Prevent updates while QD is active and report shutdown failures.
- Show raw QD log lines in Monitor, hide sensitive QD details in privacy mode and improve keyboard navigation and long status labels.

## 1.12.2

### Fixes

- Remove the extra inner border at rounded window corners on Windows.
- Align custom routing rules and their editors with the route lists and default exit.

## 1.12.1

### Changes

- Drag the window from the title bar, including the connection status and empty space between controls. Dragging no longer selects text in the header or connection panel.
- Add or remove favorite servers directly in Groups and Sources. Favorites stay in sync with Nodes.
- Switch between floating and tiled windows in niri without editing compositor rules. Floating windows open at 1000 × 700 and remain resizable. Window controls can be hidden in niri.
- Choose automatic, enabled or disabled hardware acceleration on Windows and Linux. Automatic mode switches to software rendering on the next launch if the window fails to finish rendering.
- Smooth the traffic graph and align upload and download columns across active nodes and processes. Open the process menu to create a routing or blocking rule.

### Fixes

- Measure latency through the core while TUN is active to avoid misleading 0–1 ms results from the local adapter. Keep provider history separate for servers with identical names.

Install from this release's assets:
- Windows x64: `umiray_1.12.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.12.1_amd64.deb` (`sudo apt install ./umiray_1.12.1_amd64.deb`)
- Fedora: `umiray-1.12.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.12.1-1.x86_64.rpm`)
- Arch: `umiray-bin-1.12.1-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.12.1-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.12.1_aarch64.dmg`

Existing installations update from within the client.

## 1.12.0

### Changes

- Minimalist single-window UI redesign built on Rootik 2.2: seamless bottom navigation, soft geometry, ambient theme gradients (including local image palette extraction), symmetric high-contrast light/dark surfaces, custom themed dropdown menus, and opt-in Developer mode for advanced core/YAML controls.
- Traffic Monitor with live active nodes and per-process statistics, real application icons via `procs-core`, and one-click rule creation/blocking across Linux, Windows, and macOS.
- Upgraded running process picker (`procs-core` App / Process trees / All modes) adding grouped child executables automatically and supporting command-line search.
- Configurable window controls style (`Automatic / Windows / macOS / Linux`), refreshed minimalist Setup wizard re-runnable from Settings, and seamless synchronization between Network exit selection and Routing `MATCH`.
- Hardened Kill Switch on macOS (always flushes PF anchor even if temp token is missing), added `--killswitch-off` emergency CLI flag, and automatically writes `KILLSWITCH.txt` recovery instructions into the client directory on all platforms.

Install from this release's assets:
- Windows x64: `umiray_1.12.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.12.0_amd64.deb` (`sudo apt install ./umiray_1.12.0_amd64.deb`)
- Fedora: `umiray-1.12.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.12.0-1.x86_64.rpm`)
- Arch: `umiray-bin-1.12.0-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.12.0-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.12.0_aarch64.dmg`

Existing installations update from within the client.

## 1.11.3

### Changes

- Fix: harden Linux/macOS TUN helpers, PF kill switch, and release CI

Install from this release's assets:
- Windows x64: `umiray_1.11.3_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.11.3_amd64.deb` (`sudo apt install ./umiray_1.11.3_amd64.deb`)
- Fedora: `umiray-1.11.3-1.x86_64.rpm` (`sudo dnf install ./umiray-1.11.3-1.x86_64.rpm`)
- Arch: `umiray-bin-1.11.3-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.11.3-1-x86_64.pkg.tar.zst`)
- macOS (Apple Silicon): `umiray_1.11.3_aarch64.dmg`

Existing installations update from within the client.

## 1.11.2

### Changes

- Test: use cmd.exe pipe instead of copied PING.EXE in Windows kill_by_path test

Install from this release's assets:
- Windows x64: `umiray_1.11.2_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.11.2_amd64.deb` (`sudo apt install ./umiray_1.11.2_amd64.deb`)
- Fedora: `umiray-1.11.2-1.x86_64.rpm` (`sudo dnf install ./umiray-1.11.2-1.x86_64.rpm`)
- Arch: `umiray-bin-1.11.2-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.11.2-1-x86_64.pkg.tar.zst`)

Existing installations update from within the client.

## 1.11.1

### Changes

- Fix: macOS build warnings and E0283 in sysproxy

Install from this release's assets:
- Windows x64: `umiray_1.11.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.11.1_amd64.deb` (`sudo apt install ./umiray_1.11.1_amd64.deb`)
- Fedora: `umiray-1.11.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.11.1-1.x86_64.rpm`)
- Arch: `umiray-bin-1.11.1-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.11.1-1-x86_64.pkg.tar.zst`)

Existing installations update from within the client.

## 1.11.0

### New

- Feat: add macOS kill switch and updater
- Feat: add macOS Apple Silicon support

### Changes

- Feat: auto TUN firewall helper on Linux/macOS and hardened macOS PF kill switch
- Feat: procs picker, macOS support, Linux/Wayland & Arch self-update
- Fix: keep IPv6 disabled on macOS
- Fix: use template tray icons on macOS

Install from this release's assets:
- Windows x64: `umiray_1.11.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.11.0_amd64.deb` (`sudo apt install ./umiray_1.11.0_amd64.deb`)
- Fedora: `umiray-1.11.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.11.0-1.x86_64.rpm`)
- Arch: `umiray-bin-1.11.0-1-x86_64.pkg.tar.zst` (`sudo pacman -U ./umiray-bin-1.11.0-1-x86_64.pkg.tar.zst`)

Existing installations update from within the client.

## 1.10.0

### Changes

- Update the interface to rootik 1.0.0
- Detect IP-CIDR rules that overlap TUN route exclusions instead of silently bypassing them
- Avoid false traffic-leak warnings when Windows routes the checked address through TUN
- Use the system resolver for direct fake-IP traffic on Windows
- Keep the development server from watching Rust build artifacts

Install from this release's assets:
- Windows x64: `umiray_1.10.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.10.0_amd64.deb` (`sudo apt install ./umiray_1.10.0_amd64.deb`)
- Fedora: `umiray-1.10.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.10.0-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.9.1

### Changes

- Name the running core build in the header

Install from this release's assets:
- Windows x64: `umiray_1.9.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.9.1_amd64.deb` (`sudo apt install ./umiray_1.9.1_amd64.deb`)
- Fedora: `umiray-1.9.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.9.1-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.9.0

### New

- Add miray core build with mihomo fallback

### Changes

- Keep std slots and a broken section from taking the client down

Install from this release's assets:
- Windows x64: `umiray_1.9.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.9.0_amd64.deb` (`sudo apt install ./umiray_1.9.0_amd64.deb`)
- Fedora: `umiray-1.9.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.9.0-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.8.0

### Removed

- Remove VOLT

Install from this release's assets:
- Windows x64: `umiray_1.8.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.8.0_amd64.deb` (`sudo apt install ./umiray_1.8.0_amd64.deb`)
- Fedora: `umiray-1.8.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.8.0-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.7.0

### Changes

- Volt: adapt client to umiray-core v0.2.0 (auto-TTL, rotation stats, presets)

Install from this release's assets:
- Windows x64: `umiray_1.7.0_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.7.0_amd64.deb` (`sudo apt install ./umiray_1.7.0_amd64.deb`)
- Fedora: `umiray-1.7.0-1.x86_64.rpm` (`sudo dnf install ./umiray-1.7.0-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.6.1

### New

- VOLT (Windows): chosen services, or all DIRECT traffic, go out through the
  [umiray-core](https://github.com/rityak/umiray-core) helpers, which change how outgoing
  packets are split and ordered. Turning it on downloads the helpers from the umiray-core
  release and checks them against its `checksums.txt`; it needs administrator rights.
- Auto-tune picks a VOLT method that works on this network; "Check site" tries one address
  the same way. VOLT can also handle connections to the proxy servers themselves.
- VOLT shows whether it actually works: a status in Connection, live counters, a switch in
  the tray and in the setup wizard. A crashed helper is restarted up to three times without
  dropping the connection.
- Logs: the trace level and a filter by source — core, client, VOLT.

### Changes

- umiray is described as a secure proxy client. The window says "through proxy" and
  "without proxy" where it used to say VPN; the README has a disclaimer and new screenshots.

Install from this release's assets:
- Windows x64: `umiray_1.6.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.6.1_amd64.deb` (`sudo apt install ./umiray_1.6.1_amd64.deb`)
- Fedora: `umiray-1.6.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.6.1-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.5.1

### New

- Linux: deb (Debian, Ubuntu 22.04 and newer), rpm (Fedora) and `umiray-bin` for Arch.
  Works on GNOME, KDE Plasma and Xfce, on Wayland and X11.
- TUN on Linux without running the client as root: the core gets network rights through
  polkit for each start, and DNS goes through the tunnel with systemd-resolved too.
- Kill switch on Linux (nftables); the system proxy on GNOME and KDE.
- Options a system can't do well are hidden instead of half-working: qd, "Always as
  administrator", ICMP ping and MTU probe are Windows-only for now.
- Linux: logging out or shutting down with the VPN on gives the network back; if the session
  ended too abruptly, the next sign-in does it.

### Changes

- Every node gets a country flag, also nodes with a hostname; flags and emoji in node names
  are cut out, so the flag isn't shown twice. Countries are refreshed when a subscription is
  added or updated and on "Refresh" in Connection.
- Connectivity checks of Fedora, Ubuntu, Debian, Arch, GNOME and KDE skip the fake-IP range.

Install from this release's assets:
- Windows x64: `umiray_1.5.1_x64-setup.exe`
- Debian, Ubuntu: `umiray_1.5.1_amd64.deb` (`sudo apt install ./umiray_1.5.1_amd64.deb`)
- Fedora: `umiray-1.5.1-1.x86_64.rpm` (`sudo dnf install ./umiray-1.5.1-1.x86_64.rpm`)
- Arch: `umiray-bin` from the AUR, or `PKGBUILD` with `umiray.install` from this release (`makepkg -si`)

Existing installations update from within the client; on Arch, with the package manager.

## 1.5.0

Not published: a check of the Linux build stopped the release. Its changes are in 1.5.1.

## 1.4.0

### Changes

- Update rootik 0.6.1, groups and settings cleanup
- V1.4.0_pre

For Windows x64, download `umiray_1.4.0_x64-setup.exe` from this release's assets.
Existing installations can update from within the client.

## 1.3.2

### New

- Ready-made sets "AI services" and "Geo-blocked for Russia": both go through the VPN even
  when the exit is Direct. Existing installations get them once; a deleted set stays deleted.
- A subscription that failed to update in the background now says so with a line in the
  window, and the line stays until the next successful update.
- Uninstalling the client puts the Windows proxy back: the running client is asked to quit
  cleanly before the installer removes it.

### Changes

- On the qd view "+" opens the `qd://` link dialog straight away. Files, the manual form and
  WARP belong to mihomo, and a non-`qd://` link is refused at the field.
- A subscription node keeps its address, port and path in the editor: another address is
  another node.
- Kill switch follows the capture mode: switching TUN to Proxy lifts it, and a renamed TUN
  adapter gets new allowances without unlocking the machine.
- Node names from subscriptions lose commas: a rule can lead to any node.

### Fixes

- A subscription answering with a page instead of nodes ("subscription expired", a Wi-Fi
  portal) no longer wipes the nodes and sends traffic around the VPN.
- Editing a subscription node's address no longer overwrites the neighbouring node, and
  editing one of two nodes behind the same address no longer copies it over the other.
- A second edit of a subscription node no longer erases the first one.
- A subscription deleted while it was updating no longer comes back.
- Picking TUN without administrator rights while connected no longer leaves the browser
  outside the VPN.
- Background updates no longer stop when the clock was ahead at the last update.
- A rule leading to a group or node with a comma in its name is refused instead of silently
  going through `umiray`.
- `no-resolve` after a regex rule no longer becomes its target, and a space after a comma
  inside a regex is kept.
- A comma in a rule value splits it into values instead of shifting the target.
- A new group no longer opens and edits together with the first one.
- Unsaved changes in mihomo Settings and the WireGuard mask survive leaving the section.
- An untouched node no longer offers "Save".
- Exporting settings onto the client's own database is refused.

## 1.3.1

### Changes

- V131

For Windows x64, download `umiray_1.3.1_x64-setup.exe` from this release's assets.
Existing installations can update from within the client.

## 1.3.0

### New

- First-run setup wizard, also available from the title bar: a source, the capture mode
  and the exit, step by step. "Recommended" writes a tuned mihomo config, picks the fastest
  DNS resolvers and the TUN MTU, can block ads, and has a step for options with
  trade-offs: sniffing and open NAT.
- Rule sets: downloaded lists of domains and subnets — antizapret, antifilter, Telegram,
  YouTube and more from the built-in catalog, or any list by address. Each has its own exit
  and priority and is refreshed in the background; a list from GitHub has a button that
  opens its page.
- Routing is one layered document: your rules, then rule sets and ready-made sets, then
  the client's own rules. Routing can be switched off without losing it.
- Cloudflare WARP node in one click. OpenVPN `.ovpn` and usque files can be added as
  nodes, and every mihomo protocol that has a link is supported.
- qd appears only once it is downloaded: a `qd://` link pasted into any add field
  downloads qd and hands it the subscription.
- Geo databases can be updated with a button while the core is running.
- Export settings into one file.

### Changes

- All client data — settings, documents, sources, presets, rule sets and collections —
  lives in one SQLite database, `umiray.db`. The data folder holds only the client, the
  cores, the database and what the cores read. Existing installations move on first
  start; each file is checked against the database before it is removed.
- The client always runs from `%LOCALAPPDATA%\umiray`. A copy started anywhere else
  installs itself there and starts from there; the startup task and autostart point there
  too.
- Sources moved into Connection: one card switches between nodes and sources, and one "+"
  menu adds anything — a link, a subscription, a file, WARP or a `qd://` link.
- `DIRECT` and `AUTO` are the first rows of the node list instead of a separate switch.
- When the MATCH rule in Routing points somewhere other than your choice, Connection marks
  its target, and picking another exit offers to send everything else there instead.
- DNS and sniffing are on in every capture mode, not only in TUN. DNS resolvers are picked
  from a category: no filtering, ad blocking, or any.
- The Tools section is gone: each check runs where its answer is needed.

### Fixes

- Deleting a subscription no longer stops the VPN from starting when a rule pointed at one
  of its nodes.
- With qd, sleep or a network change no longer turns the VPN off for good.
- A newer portable copy asks to close the running client instead of opening the old one.
- Nodes with the same name in two sources can both be selected.
- One broken node no longer removes its whole source from the core.
- Node code edits are saved from either view; links pasted into one line become separate
  nodes; a custom refresh interval shows what was saved.
- The setup wizard can no longer be closed in the middle of a measurement, shows when the
  capture mode could not be set, and no longer overwrites DNS chosen earlier.

For Windows x64, download `umiray_1.3.0_x64-setup.exe` from this release's assets.
Existing installations can update from within the client.

## 1.2.0

### Fixes

- Launch a release build through the installed client. A newer build copies itself to the
  installation directory; an older build cannot replace a newer installed version.
- Repair an administrator startup task that still points to another copy of the client.
  Debug builds keep their separate data, process and startup task.

For Windows x64, download `umiray_1.2.0_x64-setup.exe` from this release's assets.
Existing installations can update from within the client.

## 1.1.0

### New

- Added qd as a second engine, with an engine switch in the title bar and dedicated
  connection, source, routing, settings and log views.
- Added qd core download, process management and per-app routing import/export.

### Fixes

- Fixed tray deadlock, flicker and blank tabs.

For Windows x64, download `umiray_1.1.0_x64-setup.exe` from this release's assets.
The built-in updater can install this release from an existing installation.

## 1.0.1

### Fixes and settings

- Fixed the missing app logo in GitHub builds.
- Moved the client version and update controls into the Client section. Core maintenance
  now has its own Mihomo core section.
- Added English titles for built-in rule sets. The English interface uses the YAML
  `title_en` field when present and falls back to `title`. Custom rules and renamed
  rule sets are preserved.

### Data and development

- Stable data now lives in `%LOCALAPPDATA%\umiray`; dev data lives in
  `%LOCALAPPDATA%\umiray-dev`. On first launch, missing files are copied from the old
  directories. The originals are kept, and existing destination files are not overwritten.
- Dev uses separate `umiray-dev.exe` and `mihomo-dev.exe` processes, settings, window,
  autostart entries and firewall rules. Dev builds cannot install stable client updates.
- New dev configurations use proxy port 3091; existing ports are preserved. Stable and
  dev can run together in Proxy mode. System proxy, TUN and firewall policy remain shared
  Windows resources.

### Installation and updates

For Windows x64, download `umiray_1.0.1_x64-setup.exe` from this release's assets.
In an existing 1.0.0 installation, open Settings → Umiray Settings, select
Check for updates and confirm installation. Settings, sources and the device ID
are preserved. The `.sig` file and `latest.json` are used by the built-in updater.

## 1.0.0

First stable release for Windows x64.

### Updates and distribution

- Signed NSIS installer and update manifest published by GitHub Actions on a version tag.
- Background and manual update checks, release notes and confirmed installation with progress.
- Signature verification finishes before VPN stops. Installation refuses to proceed if the
  core, system proxy or kill-switch could not be released. User data is preserved.

### Connection

- Separate power, capture mode and routing controls. Desired and running modes are
  shown independently; mismatches offer a VPN restart.
- Node tiles and tables show latency, address, protocol, source and live traffic.
  Latency methods are configurable and fallback measurements are marked.
- Automatic core crash recovery with three attempts. Client exit also stops the core;
  orphaned processes are cleaned up on the next launch.
- Nodes are checked again after wake or a network change.

### Sources

- Import subscriptions, individual links, WireGuard and AmneziaWG `.conf` files,
  or add nodes manually through a form or code.
- Subscriptions are normalized into node records. Stored overrides survive refreshes.
- A stable device identifier avoids consuming extra subscription device slots.

### Groups and routing

- Visual group editing with live source lists or fixed selections. Groups are shared
  across routes and presets.
- Visual rule editing, routing presets and rollback. Built-in rule sets are stored
  as data in `collections/rules/`.
- Domain route lookup works before connecting.

### Windows

- Scheduled administrator launch without a UAC prompt on every start; the same task
  handles autostart.
- System proxy, TUN and kill-switch. Graceful shutdown preserves the fake-IP map.

### Anti-DPI

- WireGuard handshake obfuscation with junk packets works with vanilla servers.

### Tools

- Resolver races, DNS tampering and leaks, public IP, UDP, SNI, PMTU, speed,
  firewall, proxy, clock and route diagnostics.
- Smart DNS, automatic MTU selection, preflight checks and connection monitoring.

### Window

- Seven dock sections and customizable [rootik](https://github.com/rityak/rootik) appearance.
- Sections fill the window; only their cards scroll.
- Consistent editor toolbar: form/code and document selection on the left, saving on
  the right. Ctrl+S works wherever Save is available.
- Privacy mode hides server addresses and subscription names for screen sharing.
