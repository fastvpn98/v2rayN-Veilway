# v2rayN-Veilway

Portable Windows build of **v2rayN** with integrated **Veilway** core support (WireGuard over WebSocket + Clean Cloudflare IP + native Veilway transports).

## Releases
- **V1**: Portable `v2rayN` (`win-x64`, self-contained `.NET 10`) + Go `veilway-core.exe` (`wireguard-go` userspace + WebSocket `wss://` + Clean Cloudflare IP + mixed SOCKS5/HTTP proxy) + `vwg://` clipboard import/export + standalone Method 1 core package.
- **1.1**: Native editable `Veilway` protocol inside `v2rayN` UI + full multi-transport Rust `veilway-core.exe` (`ws`, `udp`, `udp-obfs`, `tls`, `fronted`, `fronted-shaped`, and WireGuard-over-WS).
