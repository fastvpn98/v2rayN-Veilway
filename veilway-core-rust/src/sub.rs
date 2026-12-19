use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use veilway_engine::import::{
    self, Fetcher, Library, Vault,
};
use veilway_engine::default_roots;
use veilway_proto::shape::Shape;
use veilway_proto::subscription::client::{Offer, Stored};
use veilway_proto::subscription::payload::{
    dialable, private, Http2, Profile, Stream, Transport,
};

struct JsonFileVault(Option<PathBuf>);

impl Vault for JsonFileVault {
    fn load(&self) -> io::Result<Vec<Stored>> {
        let Some(path) = &self.0 else {
            return Ok(Vec::new());
        };
        match std::fs::read(path) {
            Ok(bytes) => import::read_vault(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn save(&self, held: &[Stored]) -> io::Result<()> {
        let Some(path) = &self.0 else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let bytes = import::write_vault(held);
        std::fs::write(path, bytes)
    }
}

use crate::{now_unix, sync_network_clock};

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3 / 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn format_host_port(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    }
}

fn http2_str(h2: Http2) -> &'static str {
    match h2 {
        Http2::Off => "off",
        Http2::Fetch => "fetch",
        Http2::Full => "full",
    }
}

fn shape_name(shape: &Shape) -> &'static str {
    for name in ["post-stream", "get-stream", "put-poll", "get-poll"] {
        if Shape::preset(name).as_ref() == Some(shape) {
            return name;
        }
    }
    "post-stream"
}

fn emit_stream_uris(
    out: &mut Vec<String>,
    transport_name: &str,
    stream: &Stream,
    priv_b64: &str,
    pbk_b64: &str,
    psk_b64: Option<&str>,
    tpk_b64: Option<&str>,
    secret_b64: &str,
    tunnel_addr: &str,
    dns_csv: &str,
    mtu: u16,
    cookie: Option<&str>,
    shape: Option<&str>,
    profile_label: &str,
) {
    let total = stream.candidates.len();
    for (idx, cand) in stream.candidates.iter().enumerate() {
        let mut q = vec![
            format!("transport={}", url_encode(transport_name)),
            format!("pbk={}", url_encode(pbk_b64)),
            format!("secret={}", url_encode(secret_b64)),
            format!("addr={}", url_encode(tunnel_addr)),
            format!("mtu={mtu}"),
        ];
        if let Some(psk) = psk_b64 {
            q.push(format!("psk={}", url_encode(psk)));
        }
        if let Some(tpk) = tpk_b64 {
            q.push(format!("tpk={}", url_encode(tpk)));
        }
        if !cand.host.is_empty() {
            q.push(format!("host={}", url_encode(&cand.host)));
        }
        if let Some(sni) = &cand.sni {
            if !sni.is_empty() {
                q.push(format!("sni={}", url_encode(sni)));
            }
        }
        if !stream.path.is_empty() {
            q.push(format!("path={}", url_encode(&stream.path)));
        }
        if !dns_csv.is_empty() {
            q.push(format!("dns={}", url_encode(dns_csv)));
        }
        let h2 = http2_str(cand.http2);
        if h2 != "fetch" {
            q.push(format!("http2={h2}"));
        }
        if let Some(sh) = shape {
            q.push(format!("shape={}", url_encode(sh)));
        }
        if let Some(ck) = cookie {
            if !ck.is_empty() {
                q.push(format!("cookie={}", url_encode(ck)));
            }
        }
        if !cand.pins.is_empty() {
            let pins_csv = cand
                .pins
                .iter()
                .map(|p| B64.encode(p))
                .collect::<Vec<_>>()
                .join(",");
            q.push(format!("pins={}", url_encode(&pins_csv)));
        }
        if cand.self_signed {
            q.push("self_signed=1".to_owned());
        }

        let suffix = if total > 1 {
            format!("-{}", idx + 1)
        } else {
            String::new()
        };
        let remark = format!("{profile_label}-{transport_name}{suffix}");
        let host_port = format_host_port(cand.address.address());
        out.push(format!(
            "vwg://{}@{}?{}#{}",
            url_encode(priv_b64),
            host_port,
            q.join("&"),
            url_encode(&remark),
        ));
    }
}

fn profile_to_vwg_uris(profile: &Profile, fallback_priv: Option<&[u8; 32]>) -> Result<Vec<String>> {
    let priv_bytes: [u8; 32] = if let Some(p) = &profile.device.private_key {
        *p.expose()
    } else if let Some(p) = fallback_priv {
        *p
    } else {
        bail!("subscription profile '{}' has no device private key", profile.id);
    };
    let priv_b64 = B64.encode(priv_bytes);
    let pbk_b64 = B64.encode(profile.inbound_public_key);
    let psk_b64 = profile
        .device
        .preshared_key
        .as_ref()
        .map(|k| B64.encode(k.expose()));
    let profile_tpk_b64 = profile.transport_public_key.map(|k| B64.encode(k));
    let secret_b64 = profile
        .device
        .transport_secrets
        .first()
        .map(|s| B64.encode(s.expose()))
        .unwrap_or_default();

    let tunnel_addr = profile
        .device
        .addresses
        .first()
        .map(|ip| match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        })
        .unwrap_or_else(|| "10.66.0.2/32".to_owned());

    let dns_csv = if !profile.gateways.is_empty() {
        profile
            .gateways
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    } else {
        "1.1.1.1,8.8.8.8".to_owned()
    };

    let mtu = if profile.mtu > 0 { profile.mtu } else { 1280 };
    let picked_name = profile.name.pick(&[]).0.trim();
    let label = if !picked_name.is_empty() {
        format!("Veilway-{picked_name}")
    } else {
        format!("Veilway-{}", profile.id)
    };

    let mut uris = Vec::new();
    for tr in &profile.transports {
        match tr {
            Transport::Udp(dials) => {
                for (i, d) in dials.iter().enumerate() {
                    let mut q = vec![
                        "transport=udp".to_owned(),
                        format!("pbk={}", url_encode(&pbk_b64)),
                        format!("addr={}", url_encode(&tunnel_addr)),
                        format!("mtu={mtu}"),
                        format!("dns={}", url_encode(&dns_csv)),
                    ];
                    if let Some(psk) = &psk_b64 {
                        q.push(format!("psk={}", url_encode(psk)));
                    }
                    let suffix = if dials.len() > 1 { format!("-{}", i + 1) } else { String::new() };
                    let remark = format!("{label}-udp{suffix}");
                    uris.push(format!(
                        "vwg://{}@{}?{}#{}",
                        url_encode(&priv_b64),
                        format_host_port(d.address()),
                        q.join("&"),
                        url_encode(&remark),
                    ));
                }
            }
            Transport::UdpObfs(dials) => {
                for (i, d) in dials.iter().enumerate() {
                    let mut q = vec![
                        "transport=udp-obfs".to_owned(),
                        format!("pbk={}", url_encode(&pbk_b64)),
                        format!("secret={}", url_encode(&secret_b64)),
                        format!("addr={}", url_encode(&tunnel_addr)),
                        format!("mtu={mtu}"),
                        format!("dns={}", url_encode(&dns_csv)),
                    ];
                    if let Some(psk) = &psk_b64 {
                        q.push(format!("psk={}", url_encode(psk)));
                    }
                    if let Some(tpk) = &profile_tpk_b64 {
                        q.push(format!("tpk={}", url_encode(tpk)));
                    }
                    let suffix = if dials.len() > 1 { format!("-{}", i + 1) } else { String::new() };
                    let remark = format!("{label}-udp-obfs{suffix}");
                    uris.push(format!(
                        "vwg://{}@{}?{}#{}",
                        url_encode(&priv_b64),
                        format_host_port(d.address()),
                        q.join("&"),
                        url_encode(&remark),
                    ));
                }
            }
            Transport::Tls(stream) => emit_stream_uris(
                &mut uris,
                "tls",
                stream,
                &priv_b64,
                &pbk_b64,
                psk_b64.as_deref(),
                profile_tpk_b64.as_deref(),
                &secret_b64,
                &tunnel_addr,
                &dns_csv,
                mtu,
                None,
                None,
                &label,
            ),
            Transport::Ws(stream) => emit_stream_uris(
                &mut uris,
                "ws",
                stream,
                &priv_b64,
                &pbk_b64,
                psk_b64.as_deref(),
                profile_tpk_b64.as_deref(),
                &secret_b64,
                &tunnel_addr,
                &dns_csv,
                mtu,
                None,
                None,
                &label,
            ),
            Transport::Fronted(stream) => emit_stream_uris(
                &mut uris,
                "fronted",
                stream,
                &priv_b64,
                &pbk_b64,
                psk_b64.as_deref(),
                profile_tpk_b64.as_deref(),
                &secret_b64,
                &tunnel_addr,
                &dns_csv,
                mtu,
                None,
                None,
                &label,
            ),
            Transport::FrontedShaped(stream, shape) => emit_stream_uris(
                &mut uris,
                "fronted-shaped",
                stream,
                &priv_b64,
                &pbk_b64,
                psk_b64.as_deref(),
                profile_tpk_b64.as_deref(),
                &secret_b64,
                &tunnel_addr,
                &dns_csv,
                mtu,
                None,
                Some(shape_name(shape)),
                &label,
            ),
            Transport::WsPlain { key, cookie, stream } => {
                let tpk = B64.encode(key);
                emit_stream_uris(
                    &mut uris,
                    "ws-plain",
                    stream,
                    &priv_b64,
                    &pbk_b64,
                    psk_b64.as_deref(),
                    Some(&tpk),
                    &secret_b64,
                    &tunnel_addr,
                    &dns_csv,
                    mtu,
                    Some(cookie),
                    None,
                    &label,
                );
            }
            Transport::FakeTls { key, candidates } => {
                let tpk = B64.encode(key);
                for (i, cand) in candidates.iter().enumerate() {
                    let mut q = vec![
                        "transport=faketls".to_owned(),
                        format!("pbk={}", url_encode(&pbk_b64)),
                        format!("tpk={}", url_encode(&tpk)),
                        format!("secret={}", url_encode(&secret_b64)),
                        format!("sni={}", url_encode(&cand.sni)),
                        format!("addr={}", url_encode(&tunnel_addr)),
                        format!("mtu={mtu}"),
                        format!("dns={}", url_encode(&dns_csv)),
                    ];
                    if let Some(psk) = &psk_b64 {
                        q.push(format!("psk={}", url_encode(psk)));
                    }
                    let suffix = if candidates.len() > 1 { format!("-{}", i + 1) } else { String::new() };
                    let remark = format!("{label}-faketls{suffix}");
                    uris.push(format!(
                        "vwg://{}@{}?{}#{}",
                        url_encode(&priv_b64),
                        format_host_port(cand.address.address()),
                        q.join("&"),
                        url_encode(&remark),
                    ));
                }
            }
        }
    }

    Ok(uris)
}

pub async fn run_resolve_sub(args: &[String]) -> Result<()> {
    let mut link = String::new();
    let mut vault_path: Option<PathBuf> = None;
    let mut dial_override: Option<SocketAddr> = None;
    let mut leave_after = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| anyhow!("missing path after --vault"))?;
                vault_path = Some(PathBuf::from(v));
            }
            "--dial" => {
                i += 1;
                let d = args.get(i).ok_or_else(|| anyhow!("missing addr after --dial"))?;
                let parsed: SocketAddr = if d.contains(':') {
                    d.parse().with_context(|| format!("invalid --dial socket addr: {d}"))?
                } else {
                    SocketAddr::new(d.parse::<IpAddr>().with_context(|| format!("invalid --dial ip: {d}"))?, 443)
                };
                dial_override = Some(parsed);
            }
            "--leave" => {
                leave_after = true;
            }
            other if !other.starts_with('-') && link.is_empty() => {
                link = other.to_owned();
            }
            other => bail!("unknown argument to resolve-sub: {other}"),
        }
        i += 1;
    }

    if link.trim().is_empty() {
        bail!("usage: veilway-core resolve-sub <veilway://sub/...> [--vault <path>] [--dial <ip[:port]>]");
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    sync_network_clock(dial_override).await;

    let (mut library, _damaged) = Library::open(Box::new(JsonFileVault(vault_path)))
        .map_err(|e| anyhow!("failed to open veilway vault: {e}"))?;

    let mut fetcher = Fetcher::new(default_roots(), None);
    fetcher.resolve = Arc::new(move |host: String, port: u16| {
        Box::pin(async move {
            if let Some(override_addr) = dial_override {
                return Ok(vec![override_addr]);
            }
            let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
                Ok(iter) => iter
                    .filter(|a| dialable(a.ip()) && !private(a.ip()))
                    .collect(),
                Err(_) => Vec::new(),
            };
            // Iran DNS fallback for Cloudflare Quick Tunnels when DNS is blocked or poisoned
            if host.ends_with(".trycloudflare.com") {
                for cf_ip in [
                    IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42)),
                    IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
                    IpAddr::V4(Ipv4Addr::new(104, 18, 2, 50)),
                ] {
                    let sa = SocketAddr::new(cf_ip, port);
                    if !addrs.contains(&sa) {
                        addrs.push(sa);
                    }
                }
            }
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
            if addrs.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("DNS resolution returned no usable public addresses for {host}:{port}"),
                ))
            } else {
                Ok(addrs)
            }
        })
    });

    let now = now_unix();
    let offer = import::open(&link).map_err(|e| anyhow!("invalid veilway link: {:?}", e.code()))?;

    let reviewed = match offer {
        Offer::Native(native) => {
            // Reuse existing enrolled device if we already imported this subscription into the vault
            let normalized = link.trim();
            let existing_device = library
                .held()
                .iter()
                .find(|h| h.link().as_deref() == Some(normalized))
                .and_then(|h| h.device().cloned());

            let fetching = import::proceed(native, existing_device)
                .map_err(|e| anyhow!("failed to prepare enrollment: {:?}", e.code()))?;
            fetcher
                .fetch(&fetching, &library, now, &[])
                .await
                .map_err(|e| anyhow!("failed to fetch veilway subscription: {:?}", e.code()))?
        }
        Offer::Carried(carried) => import::proceed_carried(carried, now, &library)
            .map_err(|e| anyhow!("failed to open carried subscription: {:?}", e.code()))?,
        Offer::Legacy(_) => bail!("legacy veilway links are not supported"),
    };

    let accepted = fetcher
        .accept(reviewed, None, &mut library)
        .await
        .map_err(|e| anyhow!("failed to confirm veilway enrollment: {:?}", e.code()))?;

    let fallback_priv = accepted.held.device().map(|d| *d.private().expose());
    let mut all_uris = Vec::new();
    for profile in &accepted.held.subscription().profiles {
        let mut uris = profile_to_vwg_uris(profile, fallback_priv.as_ref())?;
        all_uris.append(&mut uris);
    }

    if leave_after {
        let id = accepted.held.id().clone();
        let _ = fetcher.leave(&mut library, &id).await;
    }

    if all_uris.is_empty() {
        bail!("subscription contained no supported Veilway transports");
    }

    for uri in all_uris {
        println!("{uri}");
    }
    Ok(())
}
