# NWT — Network Thingy

A lightweight, 100% standalone network manager and LAN diagnostic tool written in Rust.
Zero `NetworkManager`, zero `dhcpcd` — talks directly to Linux Netlink (`rtnetlink`), `wpa_supplicant`, and a native `AF_PACKET` DHCPv4 client.

## Features
- **`nwtd`**: Lightweight background daemon listening on `/run/nwt/nwtd.sock` with automatic reconnection on boot (`/etc/nwt/autoconnect.toml`).
- **`nwt connect`**: Minimal **centered TUI** (`< wlan | eth >`) to scan and connect without memorizing flags.
- **`nwt status` / `nwt disconnect`**: Quick one-liners usable as a regular user.
- **`nwt sh`**: Interactive shell with built-in LAN audit tools (`scan`, `devices`/`arp`, `ports <host>`, `dns <domain>`, `routes`, `traffic`, `cleardata`).

## Build & Install
```bash
cargo build --release
sudo install -m 755 target/release/nwt /usr/bin/nwt
sudo install -m 755 target/release/nwtd /usr/bin/nwtd
```
## Service Activation

- **systemd**

```systemd
sudo install -m 644 systemd/nwtd.service /etc/systemd/system/nwtd.service
sudo systemctl daemon-reload
sudo systemctl enable --now nwtd
```
- **OpenRC**

```openrc
sudo install -m 755 openrc/nwtd /etc/init.d/nwtd
sudo rc-update add nwtd default
sudo rc-service nwtd start
```
- **runit**

```runit
sudo install -d -m 755 /etc/sv/nwtd
sudo install -m 755 runit/nwtd/run /etc/sv/nwtd/run
sudo ln -s /etc/sv/nwtd /var/service/
```

## License

This project is licensed under the MIT license. Check the LICENSE file for more details.
