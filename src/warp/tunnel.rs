use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::storage::RingBuffer;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::socks_udp::SocksUdpRelay;
use super::{parse_warp_address, Registration, Stack};

const WG_MTU: usize = 1280;
const WG_BUF: usize = 1600;
const KEEPALIVE_SECS: u16 = 15;
const SOCK_RX_BUF: usize = 128 * 1024;
const SOCK_TX_BUF: usize = 128 * 1024;
const CLIENT_CHUNK_SIZE: usize = 16 * 1024;
const CLIENT_TO_NET_QUEUE: usize = 16; // 16 * 16 KiB = 256 KiB bounded backpressure per conn
const PROBE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";
const MAX_ACTIVE_CONNS: usize = 64;

pub struct StartedExit {
    #[allow(dead_code)]
    pub block: String,
    pub proxy_url: String,
    pub egress_ip: String,
    alive: Arc<AtomicBool>,
    pub tunnel: JoinHandle<()>,
    pub acceptor: JoinHandle<()>,
    // Kept alive for the exit's lifetime: dropping the sender would end the
    // tunnel's stop oneshot and shut the run loop down.
    _stop: oneshot::Sender<()>,
}

impl StartedExit {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.tunnel.is_finished() && !self.acceptor.is_finished()
    }

    #[allow(dead_code)]
    pub fn stop(&self) {
        self.alive.store(false, Ordering::Release);
        self.tunnel.abort();
        self.acceptor.abort();
    }
}

impl Drop for StartedExit {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.tunnel.abort();
        self.acceptor.abort();
    }
}

enum Event {
    New {
        target: SocketAddr,
        initial_data: Vec<u8>,
        reply: oneshot::Sender<Result<NewConn, u8>>,
    },
}

struct NewConn {
    from_client_tx: mpsc::Sender<Vec<u8>>,
    to_client_rx: mpsc::Receiver<Vec<u8>>,
    wake: Arc<Notify>,
}

struct TunDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl TunDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

struct TunRx(Vec<u8>);
struct TunTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for TunRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl<'a> TxToken for TunTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRx;
    type TxToken<'a> = TunTx<'a>;

    fn receive(&mut self, _ts: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((TunRx(pkt), TunTx(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = WG_MTU;
        caps
    }
}

struct Conn {
    handle: SocketHandle,
    to_net: VecDeque<u8>,
    from_client: mpsc::Receiver<Vec<u8>>,
    from_client_done: bool,
    eof_from_client: bool,
    client_tx: mpsc::Sender<Vec<u8>>,
}

fn parse_endpoint(ep: &str) -> Option<SocketAddr> {
    if let Ok(sa) = ep.parse::<SocketAddr>() {
        return Some(sa);
    }
    None
}

async fn resolve_endpoint(reg: &Registration) -> io::Result<SocketAddr> {
    for ep in &reg.endpoints {
        if let Some(sa) = parse_endpoint(ep) {
            return Ok(sa);
        }
        if let Ok(mut addrs) = tokio::net::lookup_host(ep).await {
            if let Some(sa) = addrs.next() {
                return Ok(sa);
            }
        }
    }
    if let Some(sa) = parse_endpoint(&reg.endpoint) {
        return Ok(sa);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no usable WARP peer endpoint",
    ))
}

fn decode_key(s: &str) -> io::Result<[u8; 32]> {
    let raw = BASE64
        .decode(s.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("key base64: {e}")))?;
    if raw.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wireguard key is not 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

enum WarpRelay {
    Socks5(SocksUdpRelay),
    Direct(UdpSocket),
}

impl WarpRelay {
    async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            WarpRelay::Socks5(r) => r.send_to(payload, target).await,
            WarpRelay::Direct(sock) => sock.send(payload).await,
        }
    }

    async fn recv_from_with_scratch(
        &self,
        out: &mut [u8],
        scratch: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        match self {
            WarpRelay::Socks5(r) => r.recv_from_with_scratch(out, scratch).await,
            WarpRelay::Direct(sock) => {
                let n = sock.recv(out).await?;
                let src = sock.peer_addr().unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                Ok((n, src))
            }
        }
    }
}

async fn resolve_endpoint_candidates(reg: &Registration) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for ep in &reg.endpoints {
        if let Some(sa) = parse_endpoint(ep) {
            if !out.contains(&sa) {
                out.push(sa);
            }
            continue;
        }
        if let Ok(addrs) = tokio::net::lookup_host(ep).await {
            for sa in addrs {
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
    }
    if let Some(sa) = parse_endpoint(&reg.endpoint) {
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    for fb in ["162.159.192.1:2408", "162.159.193.1:2408"] {
        if let Ok(sa) = fb.parse::<SocketAddr>() {
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
    }
    out
}

async fn open_direct_udp(reg: &Registration) -> io::Result<(WarpRelay, SocketAddr)> {
    let mut candidates = resolve_endpoint_candidates(reg).await;
    // Prefer IPv4 endpoints first on hosts without outbound IPv6 routing.
    candidates.sort_by_key(|sa| if sa.is_ipv4() { 0 } else { 1 });
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no usable WARP peer endpoint");
    for sa in candidates {
        let bind_addr: SocketAddr = match sa.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        match UdpSocket::bind(bind_addr).await {
            Ok(sock) => match sock.connect(sa).await {
                Ok(()) => return Ok((WarpRelay::Direct(sock), sa)),
                Err(e) => last_err = e,
            },
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Spawns a per-exit WireGuard tunnel: SOCKS5 UDP relay (when `udp_proxy` is `Some`) or
/// direct UDP `2408` socket (when `udp_proxy` is `None`) -> boringtun -> smoltcp IPv6/IPv4
/// stack -> local SOCKS5 CONNECT listener. Probes the listener through `/cdn-cgi/trace`
/// before returning; returns Err (and tears the tunnel down) when the probe fails.
pub async fn start_exit(
    reg: Registration,
    block: String,
    udp_proxy: Option<&str>,
    stack: Stack,
    probe_timeout: Duration,
) -> io::Result<StartedExit> {
    let (relay, endpoint, mode_label) = match udp_proxy {
        Some(proxy) => {
            let r = SocksUdpRelay::connect(proxy, Duration::from_secs(5)).await?;
            let ep = resolve_endpoint(&reg).await?;
            (WarpRelay::Socks5(r), ep, proxy)
        }
        None => {
            let (r, ep) = open_direct_udp(&reg).await?;
            (r, ep, "direct-udp")
        }
    };
    debug!(proxy = %mode_label, %endpoint, block = %block, "WARP tunnel starting");

    let secret = StaticSecret::from(decode_key(&reg.private_key)?);
    let peer = PublicKey::from(decode_key(&reg.peer_public_key)?);
    let tun = Tunn::new(
        secret,
        peer,
        None,
        Some(KEEPALIVE_SECS),
        rand::random::<u32>(),
        None,
    );

    let local_v6 = parse_warp_address(&reg.address_v6).and_then(|a| match a {
        IpAddr::V6(v6) => Some(v6),
        _ => None,
    });
    let local_v4 = parse_warp_address(&reg.address_v4).and_then(|a| match a {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    });
    let use_v6 = matches!(stack, Stack::Ipv6 | Stack::Dual) && local_v6.is_some();
    let use_v4 = matches!(stack, Stack::Ipv4 | Stack::Dual) && local_v4.is_some();
    if !use_v6 && !use_v4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WARP registration has no address for requested stack",
        ));
    }

    let mut device = TunDevice::new();
    let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random::<u64>() | 1;
    let now_ms = 0i64;
    let mut iface = Interface::new(cfg, &mut device, Instant::from_millis(now_ms));
    iface.update_ip_addrs(|addrs| {
        if use_v6 {
            addrs
                .push(IpCidr::new(IpAddress::from(local_v6.unwrap()), 128))
                .ok();
        }
        if use_v4 {
            addrs
                .push(IpCidr::new(IpAddress::from(local_v4.unwrap()), 32))
                .ok();
        }
    });
    if use_v6 {
        let gw = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let _ = iface.routes_mut().add_default_ipv6_route(gw);
    }
    if use_v4 {
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(1, 1, 1, 1));
    }
    let sockets = SocketSet::new(Vec::new());

    let (events_tx, events_rx) = mpsc::channel::<Event>(64);
    let wake = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let alive = Arc::new(AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let acceptor = tokio::spawn(accept_loop(
        listener,
        events_tx,
        Arc::clone(&wake),
        stack,
        use_v6,
    ));
    let acceptor_abort = acceptor.abort_handle();
    let alive_flag = Arc::clone(&alive);

    let tunnel = tokio::spawn(async move {
        run_tunnel(
            tun, relay, endpoint, device, iface, sockets, events_rx, wake, stop_rx,
        )
        .await;
        // Mark exit dead and stop accepting connections immediately so no zombie
        // SOCKS5 listener stays bound after relay/tunnel failure.
        alive_flag.store(false, Ordering::Release);
        acceptor_abort.abort();
    });

    let proxy_url = format!("socks5h://127.0.0.1:{local_port}");
    match probe_exit(&proxy_url, probe_timeout).await {
        Ok(egress_ip) => {
            info!(block = %block, port = local_port, egress = %egress_ip, "WARP tunnel up");
            Ok(StartedExit {
                block,
                proxy_url,
                egress_ip,
                alive,
                tunnel,
                acceptor,
                _stop: stop_tx,
            })
        }
        Err(e) => {
            alive.store(false, Ordering::Release);
            let _ = stop_tx.send(());
            tunnel.abort();
            acceptor.abort();
            Err(e)
        }
    }
}

async fn probe_exit(proxy_url: &str, timeout: Duration) -> io::Result<String> {
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy_url).map_err(io::Error::other)?)
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(io::Error::other)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err: io::Error;
    loop {
        let attempt = tokio::time::timeout_at(deadline, client.get(PROBE_URL).send()).await;
        match attempt {
            Ok(Ok(resp)) => match resp.text().await {
                Ok(body) => {
                    let warp_on = body.lines().any(|l| l.trim() == "warp=on");
                    let ip = body
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("ip="))
                        .map(|s| s.trim().to_string());
                    if let (true, Some(ip)) = (warp_on, ip) {
                        if ip.contains(':') {
                            return Ok(ip);
                        }
                        last_err = io::Error::new(io::ErrorKind::InvalidData, "egress is not IPv6");
                    } else {
                        last_err = io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trace did not confirm warp=on",
                        );
                    }
                }
                Err(e) => last_err = io::Error::other(e),
            },
            Ok(Err(e)) => {
                let mut chain = e.to_string();
                let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&e);
                while let Some(c) = cur {
                    chain.push_str(" <- ");
                    chain.push_str(&c.to_string());
                    cur = c.source();
                }
                debug!(chain = %chain, "probe request error");
                last_err = io::Error::other(e);
            }
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "probe deadline")),
        }
        debug!(error = %last_err, "probe attempt failed");
        if tokio::time::Instant::now() >= deadline {
            return Err(last_err);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

async fn accept_loop(
    listener: TcpListener,
    events: mpsc::Sender<Event>,
    wake: Arc<Notify>,
    stack: Stack,
    use_v6: bool,
) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => break,
        };
        let events = events.clone();
        let wake = Arc::clone(&wake);
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, events, wake, stack, use_v6).await {
                debug!(error = %e, "socks client ended");
            }
        });
    }
}

async fn handle_client(
    mut stream: TcpStream,
    events: mpsc::Sender<Event>,
    wake: Arc<Notify>,
    stack: Stack,
    use_v6: bool,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy greeting timeout"))??;
    let target = if first[0] == 5 {
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[5, 0]).await?;

        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await?;
        if req[0] != 5 || req[1] != 1 {
            let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only socks5 CONNECT is supported",
            ));
        }
        match read_target(&mut stream, req[3], stack, use_v6).await {
            Ok(t) => t,
            Err(code) => {
                let _ = stream
                    .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("cannot resolve target ({code})"),
                ));
            }
        }
    } else if first[0] == b'C' {
        let (t, leftover) =
            tokio::time::timeout(Duration::from_secs(10), handle_http_connect(&mut stream, stack, use_v6))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT header timeout"))??;
        let (reply_tx, reply_rx) = oneshot::channel();
        if events
            .send(Event::New {
                target: t,
                initial_data: leftover,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "tunnel gone"));
        }
        wake.notify_one();
        let conn = match reply_rx.await {
            Ok(Ok(v)) => v,
            _ => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "tunnel rejected HTTP CONNECT",
                ));
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return pump_tunnel_stream(stream, conn).await;
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported proxy protocol (expected SOCKS5 or HTTP CONNECT)",
        ));
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    if events
        .send(Event::New {
            target,
            initial_data: Vec::new(),
            reply: reply_tx,
        })
        .await
        .is_err()
    {
        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "tunnel gone"));
    }
    wake.notify_one();
    let conn = match reply_rx.await {
        Ok(Ok(v)) => v,
        _ => {
            let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "tunnel rejected connection",
            ));
        }
    };
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    pump_tunnel_stream(stream, conn).await
}

async fn resolve_aaaa_dns_fallback(host: &str) -> Option<Ipv6Addr> {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    static CACHE: OnceLock<Mutex<HashMap<String, (Ipv6Addr, std::time::Instant)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some((ip, exp)) = guard.get(&key) {
            if *exp > std::time::Instant::now() {
                return Some(*ip);
            }
        }
    }

    // Minimal RFC 1035 AAAA query (Windows getaddrinfo often filters AAAA when host is IPv4-only).
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x4b, 0x29, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in key.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x1c, 0x00, 0x01]); // root, QTYPE=AAAA (28), QCLASS=IN

    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut buf = [0u8; 512];
    for ns in ["1.1.1.1:53", "8.8.8.8:53"] {
        if sock.send_to(&pkt, ns).await.is_err() {
            continue;
        }
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await else {
            continue;
        };
        if n < 12 || buf[0] != 0x4b || buf[1] != 0x29 {
            continue;
        }
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let mut off = 12usize;
        let skip_name = |data: &[u8], mut p: usize| -> Option<usize> {
            for _ in 0..64 {
                if p >= data.len() {
                    return None;
                }
                let l = data[p];
                if l == 0 {
                    return Some(p + 1);
                }
                if (l & 0xc0) == 0xc0 {
                    return if p + 2 <= data.len() { Some(p + 2) } else { None };
                }
                p += 1 + l as usize;
            }
            None
        };
        let mut ok = true;
        for _ in 0..qdcount {
            match skip_name(&buf[..n], off) {
                Some(next) if next + 4 <= n => off = next + 4,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        for _ in 0..ancount {
            let Some(after_name) = skip_name(&buf[..n], off) else {
                break;
            };
            if after_name + 10 > n {
                break;
            }
            let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
            let rclass = u16::from_be_bytes([buf[after_name + 2], buf[after_name + 3]]);
            let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
            let rdata = after_name + 10;
            if rdata + rdlen > n {
                break;
            }
            if rtype == 28 && rclass == 1 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[rdata..rdata + 16]);
                let ip = Ipv6Addr::from(octets);
                if let Ok(mut guard) = cache.lock() {
                    guard.insert(key, (ip, std::time::Instant::now() + Duration::from_secs(300)));
                }
                return Some(ip);
            }
            off = rdata + rdlen;
        }
    }
    None
}

async fn resolve_for_stack(host: &str, port: u16, stack: Stack, use_v6: bool) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let mut chosen: Option<SocketAddr> = None;
    if let Ok(iter) = tokio::net::lookup_host((host, port)).await {
        for sa in iter {
            let is_v6 = sa.is_ipv6();
            if stack == Stack::Ipv6 && use_v6 {
                if is_v6 {
                    chosen = Some(sa);
                    break;
                }
            } else if stack == Stack::Ipv4 && !use_v6 {
                if !is_v6 {
                    chosen = Some(sa);
                    break;
                }
            } else if chosen.is_none() || (is_v6 && use_v6 && !chosen.unwrap().is_ipv6()) {
                chosen = Some(sa);
            }
        }
    }
    if chosen.is_none() && use_v6 && matches!(stack, Stack::Ipv6 | Stack::Dual) {
        if let Some(ip6) = resolve_aaaa_dns_fallback(host).await {
            chosen = Some(SocketAddr::new(IpAddr::V6(ip6), port));
        }
    }
    chosen
}

async fn handle_http_connect(
    stream: &mut TcpStream,
    stack: Stack,
    use_v6: bool,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated CONNECT"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CONNECT header too large"));
        }
    };
    let text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 CONNECT"))?;
    let leftover = buf[header_end..].to_vec();
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    if method != "CONNECT" || authority.is_empty() {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad CONNECT line"));
    }
    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CONNECT missing port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CONNECT bad port"))?;
    let chosen = resolve_for_stack(host, port, stack, use_v6).await;
    chosen
        .map(|sa| (sa, leftover))
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "CONNECT DNS failed"))
}

async fn pump_tunnel_stream(stream: TcpStream, conn: NewConn) -> io::Result<()> {
    let NewConn {
        from_client_tx,
        mut to_client_rx,
        wake,
    } = conn;
    let (mut rd, mut wr) = stream.into_split();
    let wake_rd = Arc::clone(&wake);
    let mut read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; CLIENT_CHUNK_SIZE];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    // Bounded send applies real TCP backpressure instead of killing large uploads.
                    if from_client_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                    wake_rd.notify_one();
                }
                Err(_) => break,
            }
        }
        drop(from_client_tx);
        wake_rd.notify_one();
    });
    let mut write_task = tokio::spawn(async move {
        let mut write_ok = true;
        while let Some(chunk) = to_client_rx.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                write_ok = false;
                break;
            }
        }
        if write_ok {
            let _ = wr.shutdown().await;
        }
    });
    tokio::select! {
        _ = &mut write_task => {
            // Downstream disconnected or stream ended cleanly; stop waiting on rd.read().
            read_task.abort();
        }
        _ = &mut read_task => {
            let _ = write_task.await;
        }
    }
    Ok(())
}

async fn read_target(
    stream: &mut TcpStream,
    atyp: u8,
    stack: Stack,
    use_v6: bool,
) -> Result<SocketAddr, u8> {
    let host: String;
    let ip_direct: Option<IpAddr>;
    match atyp {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|_| 1u8)?;
            ip_direct = Some(IpAddr::V4(Ipv4Addr::from(b)));
            host = String::new();
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|_| 1u8)?;
            ip_direct = Some(IpAddr::V6(Ipv6Addr::from(b)));
            host = String::new();
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|_| 1u8)?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await.map_err(|_| 1u8)?;
            host = String::from_utf8(b).map_err(|_| 1u8)?;
            ip_direct = None;
        }
        _ => return Err(8),
    }
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await.map_err(|_| 1u8)?;
    let port = u16::from_be_bytes(port_b);

    let mut addr = match ip_direct {
        Some(ip) => SocketAddr::new(ip, port),
        None => resolve_for_stack(host.as_str(), port, stack, use_v6)
            .await
            .ok_or(4u8)?,
    };
    if !use_v6 && addr.is_ipv6() {
        let v6 = match addr.ip() {
            IpAddr::V6(v) => v,
            _ => unreachable!(),
        };
        if let Some(v4) = v6.to_ipv4_mapped() {
            addr.set_ip(IpAddr::V4(v4));
        } else {
            return Err(1);
        }
    }
    Ok(addr)
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel(
    mut tun: Tunn,
    relay: WarpRelay,
    endpoint: SocketAddr,
    mut device: TunDevice,
    mut iface: Interface,
    mut sockets: SocketSet<'static>,
    mut events: mpsc::Receiver<Event>,
    wake: Arc<Notify>,
    mut stop: oneshot::Receiver<()>,
) {
    let start = tokio::time::Instant::now();
    let now_ms = || start.elapsed().as_millis() as i64;
    let mut conns: HashMap<u64, Conn> = HashMap::new();
    let mut next_id: u64 = 1;
    let mut next_local_port: u16 = rand::random::<u16>() % 16000;
    let mut wg_rx = vec![0u8; 4096];
    let mut udp_scratch = vec![0u8; 4120];
    let mut wg_out = [0u8; WG_BUF];
    let mut scratch = [0u8; WG_BUF];
    let mut client_buf = [0u8; CLIENT_CHUNK_SIZE];
    let mut closed_handle: Vec<u64> = Vec::new();

    // Kick off the WireGuard handshake immediately.
    send_result(
        tun.format_handshake_initiation(&mut wg_out, false),
        &relay,
        endpoint,
        &mut device,
    )
    .await;

    loop {
        let has_conns = !conns.is_empty();
        // Fast tick while serving active sockets or during initial handshake window;
        // back off to 2s on idle established tunnels to cut wakeup CPU across 512 exits.
        let tick = if has_conns {
            Duration::from_millis(5)
        } else if start.elapsed() < Duration::from_secs(15) {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(2)
        };

        tokio::select! {
            _ = &mut stop => break,
            _ = wake.notified() => {}
            ev = events.recv() => {
                match ev {
                    Some(e) => {
                        handle_event(e, &mut conns, &mut iface, &mut sockets, &mut next_id, &mut next_local_port, &wake);
                    }
                    None => break,
                }
            }
            r = relay.recv_from_with_scratch(&mut wg_rx, &mut udp_scratch) => {
                match r {
                    Ok((n, _src)) => {
                        debug!(len = n, "udp rx");
                        send_result(
                            tun.decapsulate(None, &wg_rx[..n], &mut wg_out),
                            &relay,
                            endpoint,
                            &mut device,
                        ).await;
                        // Drain queued tunnel packets/network writes.
                        for _ in 0..64 {
                            let res = tun.decapsulate(None, &[], &mut scratch);
                            let done = matches!(res, TunnResult::Done | TunnResult::Err(_));
                            send_result(res, &relay, endpoint, &mut device).await;
                            if done {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "WARP relay recv failed; tunnel closing");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(tick) => {}
        }

        // Pull pending client data only while smoltcp has room in its TX window or to_net is small;
        // remaining chunks wait safely inside the bounded mpsc channel for real backpressure.
        let now = Instant::from_millis(now_ms());
        for (&id, conn) in conns.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
            while !conn.from_client_done && conn.to_net.len() < SOCK_TX_BUF {
                match conn.from_client.try_recv() {
                    Ok(chunk) => conn.to_net.extend(chunk),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        conn.from_client_done = true;
                        conn.eof_from_client = true;
                        break;
                    }
                }
            }
            while sock.may_send() && !conn.to_net.is_empty() {
                let (front, _) = conn.to_net.as_slices();
                match sock.send_slice(front) {
                    Ok(n) if n > 0 => {
                        conn.to_net.drain(..n);
                    }
                    _ => break,
                }
            }
            if conn.to_net.is_empty() && conn.eof_from_client && sock.may_send() {
                sock.close();
                conn.eof_from_client = false;
            }
            if sock.can_recv() && conn.client_tx.capacity() > 0 {
                while conn.client_tx.capacity() > 0 {
                    match sock.recv_slice(&mut client_buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = client_buf[..n].to_vec();
                            if conn.client_tx.try_send(chunk).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let client_gone = conn.client_tx.is_closed();
            let rx_drained = !sock.can_recv();
            let tx_drained = conn.to_net.is_empty() && !conn.eof_from_client;
            let state = sock.state();
            if client_gone && (tx_drained || !sock.is_open()) {
                closed_handle.push(id);
            } else if (!sock.is_open() || matches!(state, tcp::State::Closed))
                && rx_drained
                && tx_drained
            {
                closed_handle.push(id);
            }
        }
        if conns.len() > MAX_ACTIVE_CONNS {
            let over: Vec<u64> = conns.keys().skip(MAX_ACTIVE_CONNS).copied().collect();
            for id in over {
                if let Some(c) = conns.remove(&id) {
                    sockets.remove(c.handle);
                }
            }
        }

        iface.poll(now, &mut device, &mut sockets);

        // Flush smoltcp egress through WireGuard before dropping closed handles
        // so final FIN-ACK packets actually leave the tunnel.
        while let Some(pkt) = device.tx.pop_front() {
            send_result(
                tun.encapsulate(&pkt, &mut wg_out),
                &relay,
                endpoint,
                &mut device,
            )
            .await;
        }
        for id in closed_handle.drain(..) {
            if let Some(c) = conns.remove(&id) {
                sockets.remove(c.handle);
            }
        }

        // Timers: keepalives, rekey, handshake retries.
        let timer_res = tun.update_timers(&mut scratch);
        send_result(timer_res, &relay, endpoint, &mut device).await;

        if !conns.is_empty() && device.rx.is_empty() {
            // Keep CPU polite while polling idle sockets.
            tokio::task::yield_now().await;
        }
    }

    for id in conns.keys().copied().collect::<Vec<_>>() {
        if let Some(c) = conns.remove(&id) {
            sockets.remove(c.handle);
        }
    }
    debug!("WARP tunnel task stopped");
}

#[allow(clippy::too_many_arguments)]
fn handle_event(
    ev: Event,
    conns: &mut HashMap<u64, Conn>,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    next_id: &mut u64,
    next_local_port: &mut u16,
    wake: &Arc<Notify>,
) {
    match ev {
        Event::New {
            target,
            initial_data,
            reply,
        } => {
            if conns.len() >= MAX_ACTIVE_CONNS {
                debug!(active = conns.len(), "conn limit rejected");
                let _ = reply.send(Err(5));
                return;
            }
            let id = *next_id;
            *next_id = next_id.wrapping_add(1);
            let rx_buf = RingBuffer::new(vec![0u8; SOCK_RX_BUF]);
            let tx_buf = RingBuffer::new(vec![0u8; SOCK_TX_BUF]);
            let mut socket = tcp::Socket::new(rx_buf, tx_buf);
            let remote = IpEndpoint::new(IpAddress::from(target.ip()), target.port());
            // smoltcp 0.14 rejects local port 0 (ConnectError::Unaddressable).
            let port_offset = *next_local_port;
            *next_local_port = port_offset.wrapping_add(1) % 16000;
            let local = IpListenEndpoint {
                addr: None,
                port: 49152 + port_offset,
            };
            if let Err(e) = socket.connect(iface.context(), remote, local) {
                debug!(?target, error = ?e, "smoltcp connect failed");
                let code = match e {
                    tcp::ConnectError::InvalidState => 1,
                    tcp::ConnectError::Unaddressable => 4,
                };
                let _ = reply.send(Err(code));
                return;
            }
            let handle = sockets.add(socket);
            let (client_tx, client_rx) = mpsc::channel::<Vec<u8>>(256);
            let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(CLIENT_TO_NET_QUEUE);
            let mut to_net = VecDeque::new();
            if !initial_data.is_empty() {
                to_net.extend(initial_data);
            }
            conns.insert(
                id,
                Conn {
                    handle,
                    to_net,
                    from_client: from_client_rx,
                    from_client_done: false,
                    eof_from_client: false,
                    client_tx,
                },
            );
            let _ = reply.send(Ok(NewConn {
                from_client_tx,
                to_client_rx: client_rx,
                wake: Arc::clone(wake),
            }));
        }
    }
}

async fn send_result(
    res: TunnResult<'_>,
    relay: &WarpRelay,
    endpoint: SocketAddr,
    device: &mut TunDevice,
) {
    match res {
        TunnResult::WriteToNetwork(pkt) => {
            debug!(len = pkt.len(), "wg tx");
            if let Err(e) = relay.send_to(pkt, endpoint).await {
                debug!(error = %e, "WARP relay send failed");
            }
        }
        TunnResult::WriteToTunnelV6(pkt, _) | TunnResult::WriteToTunnelV4(pkt, _) => {
            debug!(len = pkt.len(), "wg rx");
            device.rx.push_back(pkt.to_vec());
        }
        TunnResult::Done => {}
        TunnResult::Err(e) => {
            debug!(error = ?e, "WireGuard packet error");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_capabilities_match_ip_medium() {
        let dev = TunDevice::new();
        let caps = dev.capabilities();
        assert_eq!(caps.medium, Medium::Ip);
        assert_eq!(caps.max_transmission_unit, WG_MTU);
    }

    #[test]
    fn endpoint_parser_handles_v6_brackets() {
        assert!(parse_endpoint("162.159.192.1:2408").is_some());
        assert!(parse_endpoint("[2606:4700:100::1]:2408").is_some());
        assert!(parse_endpoint("engage.cloudflareclient.com:2408").is_none());
    }
}
