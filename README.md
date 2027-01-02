# samsung-mcf-linux

Standalone Rust implementation of **Samsung MCF (Multi-Connectivity Framework)** for Linux — providing **Bidirectional Continue Apps Copy & Paste** and **Native Storage Share (`ksmbd` SMB3 wireless mount)** directly with Samsung Galaxy phones and tablets.

Works **100% natively with Samsung Galaxy phones and tablets** (zero third-party Android app required):
- **Copy & Paste**: Works even inside **restricted school, corporate, or café Wi-Fi networks** that block mDNS (`UDP 5353`) and AP-to-AP traffic via the **pure-Bluetooth (`BLE 0x0075` + `BT Classic RFCOMM`)** transport.
- **Native Storage Share**: Wirelessly mounts your Galaxy phone/tablet's internal storage via Samsung's built-in kernel **`ksmbd` SMB3** server (`gio mount` rootless GVFS or `mount.cifs`), sharing the clipboard daemon's RFCOMM over a local Unix socket (`0600`) with zero conflict, plus concurrent **Wi-Fi Direct / P2P** fallback for AP-isolated Wi-Fi.

## Features

- **Pure-Linux Offline Key Bundle**: Uses `~/.config/samsung-mcf-linux/keys.json` (`0600`) with 5 rotating monthly `UserAesKey`s (~5 months offline validity); daily clipboard and Storage Share operation is **100% offline** with no background OAuth polling.
- **Bidirectional Pure-Bluetooth & Hybrid Clipboard (Text, HTML & Screenshots/Images)**:
	- `--transport hybrid` *(default)*: Uses mDNS/TCP on normal Wi-Fi and falls back seamlessly to Bluetooth RFCOMM + BLE `0x0075` on isolated networks.
	- `--transport bt`: Pure Bluetooth control channel (zero mDNS/LAN sockets for text/HTML); automatically brings up an encrypted Phase 2 TCP Data Channel (LAN or concurrent Wi-Fi Direct P2P) on demand for screenshots and copied image files (`image/png`, `image/jpeg`, `image/webp`, or single image files from `text/uri-list`).
	- `--transport lan`: LAN mDNS/TCP only (no Bluetooth radio).
- **Native Wireless Storage Share (`galaxy-storage`)**:
	- One-command wireless mount (`galaxy-storage`) using rootless `gio mount smb://...` (or `--mount-mode cifs`).
	- Shares the running clipboard daemon's BlueZ RFCOMM via `$XDG_RUNTIME_DIR/samsung-mcf.sock` — no need to stop the clipboard service.
	- Auto-detects the active Wi-Fi/Hotspot interface (ignoring VPN `tun`/`wg` routes) and supports concurrent **Wi-Fi Direct / P2P** (`--p2p`) via `NetworkManager`.
- **Lightweight & Low-Power on Both Devices**:
	- Event-driven Wayland clipboard watcher (`wl-paste --watch`, **0.0% idle CPU**, ~10 MB RSS).
	- On-demand RFCOMM sessions (`3A622E58-C035-4A26-928C-5601DDE7C657`) torn down immediately after clip transfer.
	- Burst-only BLE `0x0075` advertising (max 10s, cancelled early on peer fetch).
	- Plain-text extraction for mobile web HTML copies and automatic JPEG/WebP → PNG normalization (via `magick` or `ffmpeg`) so pasted phone photos work in every Wayland/X11 app.

## Workspace Layout

- `crates/mcf-proto` — MCF proto3 wire messages (`prost`), `HandlerId`/`CommandType`/`AuthType` enums, and varint length-delimited framing.
- `crates/mcf-cloud` — Samsung Cloud key bundle loader/saver, 12-hour rotating `AccountHash`, pure-software RSA-2048 CSR, and key provisioning helpers.
- `crates/mcf-transport` — AES-256-GCM, AES-256-CBC+PKCS7, NIST P-256 ECDH, 3-way `AuthHandler`, `_mcfds._tcp.local.` mDNS, generic `McfConnection<S>` over `tokio` TCP and BlueZ `bluer` RFCOMM, and BLE `0x0075` XOR radio monitor/advertiser.
- `crates/mcf-clipboard` — `HandlerId=2` Copy & Paste state machine (`NOTIFY`/`GET_CLIP_METADATA`), GZip `ClipboardSyncDataContract`, 20 KiB inline threshold, BLE `CopyPasteHandler` LTV, and event-driven Wayland (`wl-clipboard`) + X11 (`xclip`/`xsel`) backends.
- `crates/mcf-storage` — `HandlerId=6` (`appId=10`) Storage Share protocol, `ContinuitySDK` encrypted TCP (`1102`) client, `NetworkManager` Wi-Fi Direct / P2P driver, and `gio mount` / `mount.cifs` drivers.
- `crates/mcf-cli` — CLI (`login`, `import-keys`, `discover`, `bt-scan`, `auth-test`, `clipboard-daemon`, `storage-status`, `storage-mount`, `send-clip`, `pull-clip`) and shared Unix socket IPC.
- `scripts/` — `install-service.sh` (installs `mcf-cli`, `galaxy-storage`, and `systemd --user` unit) and `galaxy-storage.sh`.

## Prerequisites (Linux)

- Rust toolchain (`cargo`), `pkg-config`, and `libdbus-1-dev` / `dbus` (for `bluer`).
- Wayland (`wl-clipboard`: `wl-paste`, `wl-copy`) or X11 (`xclip` / `xsel`).
- For Storage Share: `gvfs-smb` (`gio mount`, rootless default) or `cifs-utils` (`mount.cifs`), plus `iproute2` (`ip`) and `iw`.
- BlueZ (`bluetoothd`) running, with your Galaxy phone/tablet **paired** to your Linux PC.
- On your Galaxy device: enable **Settings → Connected devices → Continue apps on other devices** (and **Storage share** if using wireless mounting).

## Step-by-Step Setup Guide

### Step 1: Pair Your Galaxy Device with Linux

1. Make sure Bluetooth is powered on and pairable on Linux:
	```sh
	bluetoothctl power on
	bluetoothctl pairable on
	bluetoothctl discoverable on
	```
2. Pair your Galaxy phone or tablet from your phone's Bluetooth settings (if this laptop previously paired with the same phone on a Windows dual-boot partition, **unpair/forget** the laptop on your phone first to avoid Bluetooth link-key conflicts).
3. Record both Bluetooth MAC addresses:
	```sh
	# Your Linux PC's BT MAC (Controller ...)
	bluetoothctl show | grep Controller

	# Your paired Galaxy device's BT MAC
	bluetoothctl devices Paired
	```
4. On your Galaxy phone/tablet, enable **Settings → Connected devices → Continue apps on other devices**.

### Step 2: Build the Release Binary

```sh
cargo test --workspace
cargo build --release
```

### Step 3: One-Time Samsung Account Login (Offline Keys)

Provision `~/.config/samsung-mcf-linux/keys.json` (`0600`) using your **Linux PC's BT MAC**:

```sh
./target/release/mcf-cli login --bt-mac AA:BB:CC:DD:EE:FF --device-name "Linux PC"
```

1. Your browser will open the Samsung Account sign-in page. Sign in normally.
2. When the final redirect `ms-app://.../?code=...` appears (if the browser stays on a loading spinner, open **DevTools → Console** and copy the blocked `ms-app://...` URL), paste it into the terminal and press Enter.
3. On your Galaxy phone/tablet, toggle **Continue apps on other devices** **off and back on once** so the phone syncs your newly registered Linux PC from Samsung Cloud.
4. Daily clipboard sync afterwards is **100% offline** — no cloud calls and no re-login required.

*(Alternatively, import an existing bundle with `mcf-cli import-keys --input ./bundle.json --bt-mac AA:BB:CC:DD:EE:FF`.)*

### Step 4: Install & Enable as a Linux `systemd --user` Service

Install `~/.local/bin/mcf-cli`, `~/.config/systemd/user/samsung-mcf-clipboard.service`, and `~/.config/samsung-mcf-linux/daemon.env`:

```sh
./scripts/install-service.sh
```

Edit `~/.config/samsung-mcf-linux/daemon.env` and set your paired Galaxy device BT MAC(s):

```ini
MCF_TRANSPORT=bt
MCF_BT_PEERS="--bt-peer 11:22:33:44:55:66"
```

- Use `MCF_TRANSPORT=bt` for pure Bluetooth (works in school, corporate, and café Wi-Fi that block mDNS/P2P).
- Use `MCF_TRANSPORT=hybrid` to use LAN mDNS/TCP on home Wi-Fi with automatic Bluetooth fallback.
- To sync multiple Galaxy devices (e.g., phone + tablet), list multiple `--bt-peer` flags in `MCF_BT_PEERS`.

Enable and start the background service so it launches automatically on login:

```sh
systemctl --user enable --now samsung-mcf-clipboard.service
systemctl --user status samsung-mcf-clipboard.service
```

### Step 5: Logs, Management & Troubleshooting

```sh
# Follow live sync logs
journalctl --user -u samsung-mcf-clipboard.service -f

# Restart after editing ~/.config/samsung-mcf-linux/daemon.env
systemctl --user restart samsung-mcf-clipboard.service

# Stop and disable auto-start
systemctl --user disable --now samsung-mcf-clipboard.service
```

- **Clipboard does not sync after login**: Make sure you toggled **Continue apps on other devices** off and back on once on your Galaxy device, and that `bluetoothctl devices Paired` shows your phone as paired.
- **UUID already registered error**: Only one `mcf-cli` instance can own the Bluetooth RFCOMM profile at a time — stop any manual terminal instance before starting the `systemd --user` service.
- **Verify manually without the daemon**:
	```sh
	# Watch matching Samsung 0x0075 BLE advertisements
	~/.local/bin/mcf-cli bt-scan --timeout-secs 15

	# Verify 3-way NIST P-256 ECDH + AES-256-GCM handshake over BT RFCOMM or LAN TCP
	~/.local/bin/mcf-cli auth-test --bt-peer 11:22:33:44:55:66
	~/.local/bin/mcf-cli auth-test --peer 192.168.1.50:41234

	# Manually push or pull a single clip over BT RFCOMM
	~/.local/bin/mcf-cli send-clip --bt-peer 11:22:33:44:55:66 --text "Hello from Linux"
	~/.local/bin/mcf-cli pull-clip --bt-peer 11:22:33:44:55:66 --clip-id 1
	```


## Native Storage Share (Galaxy `ksmbd` SMB3 Mount)

Mount your Galaxy phone or tablet's internal storage natively on Linux over Wi-Fi (or Mobile Hotspot) using Samsung's built-in **Storage Share** (`ksmbd` SMB3 server) — zero third-party Android apps required.

### Prerequisites

1. On your Galaxy phone/tablet, open **Settings -> Connected devices -> Storage share** and turn it **On**.
2. Ensure your Linux PC and Galaxy device share a reachable subnet (either the same Wi-Fi network or your Galaxy phone's Mobile Hotspot).
3. If your Linux firewall (`ufw` / `firewalld`) blocks random inbound TCP ports, either allow one TCP port (e.g. `sudo ufw allow 1764/tcp`) and pass `--tcp-port 1764`, or open an ephemeral port range.
4. **Optional — Concurrent Wi-Fi Direct / P2P (for AP-isolated Wi-Fi)**: Samsung phones assign the Linux PC as Wi-Fi Direct Group Owner (`TR=31`), so run the one-time installer once to set up the isolated root helper (`/usr/local/libexec/samsung-mcf-p2p-go`), NetworkManager unmanaged rule, and `p2p-wl`-scoped UFW rules (requires `wpa_supplicant`, `iw`, and `dnsmasq`):
	```sh
	./scripts/install-p2p-go-helper.sh
	```
	This spawns a standalone no-D-Bus `wpa_supplicant` on a temporary virtual interface `p2p-wl` (2.4 GHz channel 6) with scoped DHCP (`192.168.49.1/24`), keeping your primary Wi-Fi connection intact.
5. **No conflict with Copy & Paste**: When `samsung-mcf-clipboard.service` is running, `mcf-cli storage-status` and `storage-mount` automatically share its Bluetooth RFCOMM profile over `$XDG_RUNTIME_DIR/samsung-mcf.sock` (`0600`) — no need to stop the clipboard service.

### Usage

After running `./scripts/install-service.sh`, you can use the short `galaxy-storage` helper (reads your default device MAC from `~/.config/samsung-mcf-linux/daemon.env`):

```sh
# Mount default Galaxy device via rootless GVFS (auto LAN/Hotspot + P2P fallback)
galaxy-storage

# Force Wi-Fi Direct / P2P (for AP-isolated Wi-Fi)
galaxy-storage --p2p

# Check Galaxy ksmbd status
galaxy-storage status

# Mount a specific device by BT MAC
galaxy-storage 11:22:33:44:55:66
```

Or invoke `mcf-cli` directly:

```sh
# 1. Check Galaxy ksmbd status
~/.local/bin/mcf-cli storage-status --bt-peer 11:22:33:44:55:66 --tcp-port 1764

# 2. Mount natively via rootless GVFS (gio mount -> /run/user/$UID/gvfs/smb-share:...)
# Automatically falls back to Wi-Fi Direct / P2P if on an AP-isolated Wi-Fi network
~/.local/bin/mcf-cli storage-mount --bt-peer 11:22:33:44:55:66 --tcp-port 1764

# 3. Force concurrent Wi-Fi Direct / P2P (keeps main Wi-Fi connected on AP-isolated networks)
~/.local/bin/mcf-cli storage-mount --bt-peer 11:22:33:44:55:66 --tcp-port 1764 --p2p

# 4. Optional: kernel CIFS/SMB3 mount (requires sudo + mount.cifs)
~/.local/bin/mcf-cli storage-mount --bt-peer 11:22:33:44:55:66 --tcp-port 1764 \
	--mount-mode cifs --mount-point /mnt/galaxy
```

- On the first mount, tap **Allow** on your Galaxy device's Storage Share consent prompt.
- Press `Ctrl+C` to cleanly unmount, send `smbUnmountReq`, and stop `ksmbd` on the phone.
