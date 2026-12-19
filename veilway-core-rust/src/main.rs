use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{lookup_host, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use veilway_engine::local::{Kind as ProxyKind, Local, LocalProxy};
use veilway_engine::{default_roots, State as TunnelState, Status, Tunnel};
use veilway_proto::session::KEEPALIVE;
use veilway_proto::shape::Shape;
use veilway_proto::subscription::payload::{Http2, Padding};
use veilway_proto::subscription::Secret;
use veilway_transport::{flow, faketls, Env, Front, Kind as DatagramKind, Link, Session, Target, Want};
mod sub;

use veilway_wg::ws::{run_client_to, Trust};

const APP_VERSION: &str = "1.2.0";
const WG_BUF: usize = 65_535 + 64;

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default)]
    transport: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    ws_url: String,
    #[serde(default)]
    dial_ip: String,
    #[serde(default)]
    sni: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    preshared_key: String,
    #[serde(default)]
    transport_public_key: String,
    #[serde(default)]
    transport_secret: String,
    #[serde(default)]
    cookie: String,
    #[serde(default)]
    shape: String,
    #[serde(default)]
    pins: Vec<String>,
    #[serde(default)]
    self_signed: bool,
    #[serde(default)]
    http2: String,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    tunnel_address: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dns: Vec<String>,
    #[serde(default)]
    mtu: u16,
    #[serde(default)]
    keepalive: u16,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    log_level: String,
}

fn decode_key32(raw_in: &str, name: &str) -> Result<[u8; 32]> {
    let s = raw_in.trim();
    let s = s
        .strip_prefix("sha256/")
        .or_else(|| s.strip_prefix("sha256:"))
        .unwrap_or(s)
        .trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .with_context(|| format!("invalid hex in {name}"))?;
        }
        return Ok(out);
    }
    let decoded = B64
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
        .with_context(|| format!("invalid base64/hex in {name}"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("{name} must be exactly 32 bytes"))
}

fn parse_ip_or_cidr(s: &str) -> Result<IpAddr> {
    let trimmed = s.trim();
    let ip_part = trimmed.split('/').next().unwrap_or(trimmed).trim();
    ip_part
        .parse::<IpAddr>()
        .with_context(|| format!("invalid IP address: {s}"))
}

static CLOCK_OFFSET_SECS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

fn local_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_unix() -> u64 {
    let off = CLOCK_OFFSET_SECS.load(std::sync::atomic::Ordering::Relaxed);
    local_unix().saturating_add_signed(off)
}

fn parse_http_date_unix(val: &str) -> Option<u64> {
    // Format: "Sat, 19 Dec 2026 22:26:00 GMT"
    let parts: Vec<&str> = val.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
        "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
        "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

pub async fn sync_network_clock(extra_host: Option<SocketAddr>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut targets: Vec<SocketAddr> = Vec::new();
    if let Some(a) = extra_host {
        targets.push(SocketAddr::new(a.ip(), 80));
    }
    for ip in [
        IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42)),
        IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    ] {
        let sa = SocketAddr::new(ip, 80);
        if !targets.contains(&sa) {
            targets.push(sa);
        }
    }

    let mut set = tokio::task::JoinSet::new();
    for addr in targets {
        set.spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
                .await
                .ok()?;
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).await.ok()?;
            let head = std::str::from_utf8(&buf[..n]).ok()?;
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("date") {
                        return parse_http_date_unix(v.trim());
                    }
                }
            }
            None
        });
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    while let Ok(Some(res)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        if let Ok(Some(net_ts)) = res {
            set.abort_all();
            let loc = local_unix();
            let offset = (net_ts as i64) - (loc as i64);
            if offset.abs() > 30 {
                CLOCK_OFFSET_SECS.store(offset, std::sync::atomic::Ordering::Relaxed);
                std::env::set_var("VEILWAY_CLOCK_OFFSET_SECS", offset.to_string());
                info!(offset_secs = offset, net_ts, local_ts = loc, "clock skew auto-compensated from network Date header");
            }
            return;
        }
    }
    set.abort_all();
}

fn random_index() -> u32 {
    let mut b = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    u32::from_le_bytes(b) & 0x00ff_ffff
}

fn make_tunn(priv_key: [u8; 32], pub_key: [u8; 32], psk: Option<[u8; 32]>, keepalive: Option<u16>) -> Tunn {
    Tunn::new(
        StaticSecret::from(priv_key),
        PublicKey::from(pub_key),
        psk,
        keepalive,
        random_index(),
        None,
    )
}

async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup failed for {host}:{port}"))?
        .collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()).copied() {
        return Ok(v4);
    }
    addrs
        .pop()
        .ok_or_else(|| anyhow!("no addresses resolved for {host}:{port}"))
}

fn parse_args() -> Result<(String, bool)> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-v" | "-V" | "--version" | "version" => return Ok((String::new(), true)),
            "run" => {}
            "-c" | "--config" | "-config" => {
                i += 1;
                if i >= args.len() {
                    bail!("missing config path after -c");
                }
                cfg = args[i].clone();
            }
            other => {
                if let Some(rest) = other.strip_prefix("-c=").or_else(|| other.strip_prefix("--config=")) {
                    cfg = rest.to_owned();
                } else if !other.starts_with('-') && cfg.is_empty() {
                    cfg = other.to_owned();
                }
            }
        }
        i += 1;
    }
    if cfg.is_empty() {
        cfg = "config.json".to_owned();
    }
    Ok((cfg, false))
}

fn set_connected(tx: &watch::Sender<Status>, connected: bool) {
    tx.send_modify(|s| {
        s.state = if connected {
            TunnelState::Connected { exit: None }
        } else {
            TunnelState::Connecting {
                attempt: None,
                wait: None,
            }
        };
    });
}

/// Runs plain WireGuard over a local UDP socket (either direct `udp` or local `veilway_wg::ws` bridge for `wg-ws`).
async fn run_udp_wg_pump(
    priv_key: [u8; 32],
    pub_key: [u8; 32],
    psk: Option<[u8; 32]>,
    keepalive: u16,
    remote_udp: SocketAddr,
    mut from_platform: mpsc::Receiver<Vec<u8>>,
    to_platform: mpsc::Sender<Vec<u8>>,
    status_tx: watch::Sender<Status>,
) {
    let bind_addr = if remote_udp.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            error!(%e, "failed to bind local UDP socket");
            return;
        }
    };
    if let Err(e) = sock.connect(remote_udp).await {
        error!(%e, %remote_udp, "failed to connect UDP socket");
        return;
    }

    let mut tunn = make_tunn(priv_key, pub_key, psk, Some(keepalive.max(10)));
    let mut enc_buf = vec![0u8; WG_BUF];
    let mut dec_buf = vec![0u8; WG_BUF];
    let mut net_buf = vec![0u8; WG_BUF];

    // Send initial handshake immediately
    if let TunnResult::WriteToNetwork(init) = tunn.format_handshake_initiation(&mut enc_buf, false) {
        let _ = sock.send(init).await;
    }
    set_connected(&status_tx, true);

    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            pkt = from_platform.recv() => {
                let Some(pkt) = pkt else { break };
                match tunn.encapsulate(&pkt, &mut enc_buf) {
                    TunnResult::WriteToNetwork(dg) => {
                        let _ = sock.send(dg).await;
                    }
                    _ => {}
                }
            }
            recv = sock.recv(&mut net_buf) => {
                let Ok(n) = recv else { continue };
                let mut input: &[u8] = &net_buf[..n];
                loop {
                    match tunn.decapsulate(None, input, &mut dec_buf) {
                        TunnResult::WriteToNetwork(reply) => {
                            let _ = sock.send(reply).await;
                            input = &[];
                        }
                        TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            let _ = to_platform.try_send(ip_pkt.to_vec());
                            break;
                        }
                        _ => break,
                    }
                }
            }
            _ = tick.tick() => {
                match tunn.update_timers(&mut enc_buf) {
                    TunnResult::WriteToNetwork(dg) => {
                        let _ = sock.send(dg).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Runs WireGuard over any native Veilway transport (`ws`, `ws-plain`, `udp-obfs`, `tls`, `fronted`, `fronted-shaped`, `faketls`).
async fn run_native_transport_pump(
    priv_key: [u8; 32],
    pub_key: [u8; 32],
    psk: Option<[u8; 32]>,
    link: Link,
    target: Target,
    mut from_platform: mpsc::Receiver<Vec<u8>>,
    to_platform: mpsc::Sender<Vec<u8>>,
    status_tx: watch::Sender<Status>,
) {
    let tunn = Arc::new(Mutex::new(make_tunn(priv_key, pub_key, psk, None)));
    let env = Env {
        device: Arc::new(now_unix),
        now: Arc::new(now_unix),
        roots: default_roots(),
        socket: None,
    };

    let mut enc_buf = vec![0u8; WG_BUF];
    let mut dec_buf = vec![0u8; WG_BUF];
    let mut backoff = Duration::from_millis(500);

    loop {
        let tunn_src = tunn.clone();
        let source = Arc::new(Mutex::new(move |want: Want| -> Option<Vec<u8>> {
            let mut t = tunn_src.lock().ok()?;
            let mut buf = [0u8; 256];
            match want {
                Want::First => {
                    if t.time_since_last_handshake().is_some() {
                        if let TunnResult::WriteToNetwork(d) = t.encapsulate(&[], &mut buf) {
                            return Some(d.to_vec());
                        }
                    }
                    if let TunnResult::WriteToNetwork(d) = t.format_handshake_initiation(&mut buf, true) {
                        return Some(d.to_vec());
                    }
                    None
                }
                Want::Keepalive => {
                    if t.time_since_last_handshake().is_none() {
                        return None;
                    }
                    if let TunnResult::WriteToNetwork(d) = t.encapsulate(&[], &mut buf) {
                        return Some(d.to_vec());
                    }
                    None
                }
            }
        }));

        let mut session = match Session::open(&link, target.clone(), env.clone(), source) {
            Ok(s) => s,
            Err(e) => {
                error!(transport = target.name(), error = %e, "native transport config refused");
                return;
            }
        };

        info!(transport = target.name(), "opening native Veilway session");
        set_connected(&status_tx, true);

        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let ended = loop {
            tokio::select! {
                pkt = from_platform.recv() => {
                    let Some(pkt) = pkt else {
                        session.close().await;
                        return;
                    };
                    let f = flow(&pkt);
                    let dg = {
                        let mut t = tunn.lock().unwrap_or_else(|e| e.into_inner());
                        match t.encapsulate(&pkt, &mut enc_buf) {
                            TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
                            _ => None,
                        }
                    };
                    if let Some(d) = dg {
                        session.send(d, DatagramKind::Packet { flow: f, control: false });
                    }
                }
                got = session.recv() => {
                    match got {
                        Ok(dg) => {
                            backoff = Duration::from_millis(500);
                            let mut input: &[u8] = &dg;
                            loop {
                                let (reply, ip_pkt) = {
                                    let mut t = tunn.lock().unwrap_or_else(|e| e.into_inner());
                                    match t.decapsulate(None, input, &mut dec_buf) {
                                        TunnResult::WriteToNetwork(r) => (Some(r.to_vec()), None),
                                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => (None, Some(p.to_vec())),
                                        _ => (None, None),
                                    }
                                };
                                if let Some(r) = reply {
                                    session.send(r, DatagramKind::Handshake);
                                    input = &[];
                                } else {
                                    if let Some(p) = ip_pkt {
                                        let _ = to_platform.try_send(p);
                                    }
                                    break;
                                }
                            }
                        }
                        Err(e) => break e,
                    }
                }
                _ = tick.tick() => {
                    let dg = {
                        let mut t = tunn.lock().unwrap_or_else(|e| e.into_inner());
                        match t.update_timers(&mut enc_buf) {
                            TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
                            _ => None,
                        }
                    };
                    if let Some(d) = dg {
                        session.send(d, DatagramKind::Handshake);
                    }
                }
            }
        };

        warn!(transport = target.name(), ?ended, "native session ended, reconnecting");
        // Reset WireGuard state if node forgot the session
        {
            let mut t = tunn.lock().unwrap_or_else(|e| e.into_inner());
            *t = make_tunn(priv_key, pub_key, psk, None);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

fn parse_http2(s: &str) -> Http2 {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" | "false" | "0" => Http2::Off,
        "full" | "prefer" | "on" | "true" | "h2" => Http2::Full,
        _ => Http2::Fetch,
    }
}

fn parse_pins(pins: &[String]) -> Result<Vec<[u8; 32]>> {
    pins.iter()
        .filter(|s| !s.trim().is_empty())
        .map(|p| decode_key32(p, "pin"))
        .collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().map(String::as_str) == Some("resolve-sub") {
        return sub::run_resolve_sub(&raw_args[1..]).await;
    }

    let (cfg_path, show_version) = parse_args()?;
    if show_version {
        println!("veilway-core {APP_VERSION}");
        return Ok(());
    }

    let raw = std::fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed to read config {cfg_path}"))?;
    let cfg: Config = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse JSON config {cfg_path}"))?;

    let filter = if cfg.log_level.eq_ignore_ascii_case("silent") {
        "off"
    } else if cfg.log_level.eq_ignore_ascii_case("debug") {
        "debug"
    } else {
        "info"
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .try_init();

    let _ = rustls::crypto::ring::default_provider().install_default();
    sync_network_clock(None).await;

    let priv_key = decode_key32(&cfg.private_key, "private_key")?;
    let pub_key = decode_key32(&cfg.public_key, "public_key")?;
    let psk = if cfg.preshared_key.trim().is_empty() {
        None
    } else {
        Some(decode_key32(&cfg.preshared_key, "preshared_key")?)
    };

    let device_pub = PublicKey::from(&StaticSecret::from(priv_key)).to_bytes();

    let tunnel_ip_str = if !cfg.tunnel_address.trim().is_empty() {
        cfg.tunnel_address.as_str()
    } else if !cfg.address.trim().is_empty() {
        cfg.address.as_str()
    } else {
        "10.77.0.2/32"
    };
    let device_ip = parse_ip_or_cidr(tunnel_ip_str)?;

    let gateway_ip: IpAddr = if !cfg.gateway.trim().is_empty() {
        parse_ip_or_cidr(&cfg.gateway)?
    } else if let Some(first_dns) = cfg.dns.first().filter(|d| !d.trim().is_empty()) {
        parse_ip_or_cidr(first_dns)?
    } else {
        match device_ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 1))
            }
            IpAddr::V6(_) => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        }
    };

    let mtu = if cfg.mtu > 0 { cfg.mtu } else { 1280 };
    let keepalive = if cfg.keepalive > 0 { cfg.keepalive } else { 25 };
    let listen_str = if cfg.listen.trim().is_empty() {
        "127.0.0.1:10818"
    } else {
        cfg.listen.trim()
    };
    let listen_addr: SocketAddr = listen_str
        .parse()
        .with_context(|| format!("invalid listen address: {listen_str}"))?;

    // Determine transport mode (supports V1 ws_url fallback cleanly)
    let transport = if !cfg.transport.trim().is_empty() {
        cfg.transport.trim().to_ascii_lowercase()
    } else if !cfg.ws_url.trim().is_empty() {
        "wg-ws".to_owned()
    } else {
        "udp".to_owned()
    };

    info!(
        version = APP_VERSION,
        %transport,
        %device_ip,
        %gateway_ip,
        mtu,
        %listen_addr,
        "starting veilway-core"
    );

    let tunnel = match transport.as_str() {
        "udp" => {
            let host = if !cfg.server.trim().is_empty() {
                cfg.server.trim()
            } else {
                bail!("udp transport requires 'server'");
            };
            let port = if cfg.port > 0 { cfg.port } else { 51820 };
            let remote = resolve_socket_addr(host, port).await?;
            info!(%remote, "using plain WireGuard UDP transport");
            Tunnel::start_direct(
                "veilway-udp".into(),
                mtu,
                vec![device_ip],
                vec![gateway_ip],
                move |from_p, to_p, st| {
                    run_udp_wg_pump(priv_key, pub_key, psk, keepalive, remote, from_p, to_p, st)
                },
            )
        }

        "wg-ws" => {
            // Build wss:// URL and optional Clean IP dial target
            let (ws_url, dial_addr) = if !cfg.ws_url.trim().is_empty() {
                let u = cfg.ws_url.trim().to_owned();
                let dial = if !cfg.dial_ip.trim().is_empty() {
                    let port = if cfg.port > 0 {
                        cfg.port
                    } else if u.starts_with("ws://") {
                        80
                    } else {
                        443
                    };
                    Some(resolve_socket_addr(cfg.dial_ip.trim(), port).await?)
                } else {
                    None
                };
                (u, dial)
            } else {
                let server = cfg.server.trim();
                if server.is_empty() {
                    bail!("wg-ws transport requires 'server' or 'ws_url'");
                }
                let port = if cfg.port > 0 { cfg.port } else { 443 };
                let host_hdr = if !cfg.host.trim().is_empty() {
                    cfg.host.trim()
                } else if !cfg.sni.trim().is_empty() {
                    cfg.sni.trim()
                } else {
                    server
                };
                let path = if cfg.path.trim().is_empty() {
                    "/wg".to_owned()
                } else if cfg.path.starts_with('/') {
                    cfg.path.trim().to_owned()
                } else {
                    format!("/{}", cfg.path.trim())
                };
                let scheme = if port == 80 { "ws" } else { "wss" };
                let url = if (scheme == "wss" && port == 443) || (scheme == "ws" && port == 80) {
                    format!("{scheme}://{host_hdr}{path}")
                } else {
                    format!("{scheme}://{host_hdr}:{port}{path}")
                };
                // If `server` differs from `host_hdr` (e.g. Clean Cloudflare IP) or `dial_ip` is set, dial it directly!
                let dial_host = if !cfg.dial_ip.trim().is_empty() {
                    Some(cfg.dial_ip.trim())
                } else if server != host_hdr || server.parse::<IpAddr>().is_ok() {
                    Some(server)
                } else {
                    None
                };
                let dial = match dial_host {
                    Some(h) => Some(resolve_socket_addr(h, port).await?),
                    None => None,
                };
                (url, dial)
            };

            let pins = parse_pins(&cfg.pins)?;
            let trust = if cfg.insecure {
                Trust::Insecure
            } else if !pins.is_empty() {
                Trust::Pins(pins)
            } else {
                Trust::Roots
            };

            let bridge_sock = UdpSocket::bind("127.0.0.1:0").await?;
            let bridge_addr = bridge_sock.local_addr()?;
            info!(%ws_url, ?dial_addr, %bridge_addr, "starting embedded WireGuard-over-WS bridge");

            tokio::spawn(async move {
                if let Err(e) = run_client_to(bridge_sock, ws_url, trust, dial_addr).await {
                    error!(%e, "wg-ws bridge exited");
                }
            });

            Tunnel::start_direct(
                "veilway-wg-ws".into(),
                mtu,
                vec![device_ip],
                vec![gateway_ip],
                move |from_p, to_p, st| {
                    run_udp_wg_pump(priv_key, pub_key, psk, keepalive, bridge_addr, from_p, to_p, st)
                },
            )
        }

        native @ ("ws" | "ws-plain" | "udp-obfs" | "tls" | "fronted" | "fronted-shaped" | "faketls") => {
            let server = if !cfg.dial_ip.trim().is_empty() {
                cfg.dial_ip.trim()
            } else if !cfg.server.trim().is_empty() {
                cfg.server.trim()
            } else if !cfg.host.trim().is_empty() {
                cfg.host.trim()
            } else {
                bail!("{native} transport requires 'server'");
            };
            let default_port = if native == "udp-obfs" {
                51820
            } else if native == "ws-plain" {
                80
            } else {
                443
            };
            let port = if cfg.port > 0 { cfg.port } else { default_port };
            let dial_addr = resolve_socket_addr(server, port).await?;

            let secret_bytes = decode_key32(&cfg.transport_secret, "transport_secret")?;
            let node_key = if !cfg.transport_public_key.trim().is_empty() {
                Some(decode_key32(&cfg.transport_public_key, "transport_public_key")?)
            } else {
                None
            };

            let link = Link {
                inbound: pub_key,
                device: device_pub,
                secret: Secret::new(secret_bytes),
                node: node_key,
                mtu,
                padding: Padding {
                    wide_max: 1023,
                    normal_max: 255,
                    keepalive: KEEPALIVE,
                },
                borrowed: Default::default(),
            };

            let host = if !cfg.host.trim().is_empty() {
                cfg.host.trim().to_owned()
            } else if !cfg.sni.trim().is_empty() {
                cfg.sni.trim().to_owned()
            } else {
                cfg.server.trim().to_owned()
            };
            let sni = if !cfg.sni.trim().is_empty() {
                Some(cfg.sni.trim().to_owned())
            } else if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                Some(host.clone())
            } else {
                None
            };
            let path = if cfg.path.trim().is_empty() {
                "/veilway-ws-tunnel".to_owned()
            } else if cfg.path.starts_with('/') {
                cfg.path.trim().to_owned()
            } else {
                format!("/{}", cfg.path.trim())
            };
            let pins = parse_pins(&cfg.pins)?;
            let http2 = parse_http2(&cfg.http2);

            let candidate = Front {
                address: dial_addr,
                sni: if native == "ws-plain" { None } else { sni },
                host,
                verify_name: None,
                pins,
                ech: false,
                self_signed: cfg.self_signed,
                http2,
                connect: None,
            };

            let target = match native {
                "udp-obfs" => Target::UdpObfs(dial_addr),
                "tls" => Target::Tls { path, candidate },
                "ws" => Target::Ws { path, candidate },
                "ws-plain" => {
                    let key = node_key.ok_or_else(|| anyhow!("ws-plain requires transport_public_key"))?;
                    let cookie = if cfg.cookie.trim().is_empty() {
                        "vw_session_id".to_owned()
                    } else {
                        cfg.cookie.trim().to_owned()
                    };
                    Target::WsPlain { path, candidate, key, cookie }
                }
                "fronted" => Target::Fronted { path, candidate },
                "fronted-shaped" => {
                    let preset_name = if cfg.shape.trim().is_empty() {
                        "post-stream"
                    } else {
                        cfg.shape.trim()
                    };
                    let shape = Shape::preset(preset_name)
                        .ok_or_else(|| anyhow!("unknown fronted-shaped preset: {preset_name} (expected post-stream, get-stream, put-poll, get-poll)"))?;
                    Target::FrontedShaped { path, candidate, shape }
                }
                "faketls" => {
                    let key = node_key.ok_or_else(|| anyhow!("faketls requires transport_public_key"))?;
                    let client = faketls::client(&link, &key);
                    Target::FakeTls { candidate, client }
                }
                _ => unreachable!(),
            };

            info!(%dial_addr, transport = target.name(), "using native Veilway transport");
            Tunnel::start_direct(
                format!("veilway-{native}"),
                mtu,
                vec![device_ip],
                vec![gateway_ip],
                move |from_p, to_p, st| {
                    run_native_transport_pump(priv_key, pub_key, psk, link, target, from_p, to_p, st)
                },
            )
        }

        other => bail!(
            "unsupported transport '{other}' (supported: wg-ws, udp, ws, ws-plain, udp-obfs, tls, fronted, fronted-shaped, faketls)"
        ),
    };

    let proxy_cfg = LocalProxy::new(listen_addr, ProxyKind::Mixed);
    let local = Local::in_tunnel(tunnel, proxy_cfg)
        .await
        .map_err(|(e, _)| anyhow!("failed to start local SOCKS5/HTTP proxy: {e}"))?;

    info!(listen = %local.addr(), "veilway-core mixed SOCKS5+HTTP proxy ready");

    tokio::signal::ctrl_c().await?;
    info!("shutting down veilway-core");
    let _ = local.stop().await;
    Ok(())
}
