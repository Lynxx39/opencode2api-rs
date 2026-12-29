use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Async SOCKS5 `UDP ASSOCIATE` relay matching Go `internal/warp/socksbind.go`.
/// Keeps the TCP control stream alive for the lifetime of the UDP association;
/// dropping `SocksUdpRelay` closes both sockets cleanly.
#[allow(dead_code)]
pub struct SocksUdpRelay {
    _control: TcpStream,
    udp: UdpSocket,
    relay_addr: SocketAddr,
}

#[allow(dead_code)]
impl SocksUdpRelay {
    pub async fn connect(proxy: &str, timeout: Duration) -> io::Result<Self> {
        let proxy_addr: SocketAddr = proxy.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid SOCKS5 proxy socket address: {proxy}"),
            )
        })?;

        let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(proxy_addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 TCP connect timeout"))??;

        // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut head = [0u8; 2];
        tokio::time::timeout(timeout, tcp.read_exact(&mut head))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout"))??;
        if head != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 greeting rejected",
            ));
        }

        // UDP ASSOCIATE: VER=5, CMD=3, RSV=0, ATYP=1, 0.0.0.0:0
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut reply = [0u8; 4];
        tokio::time::timeout(timeout, tcp.read_exact(&mut reply))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP associate timeout"))??;
        if reply[0] != 0x05 || reply[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SOCKS5 UDP associate refused (code {})", reply[1]),
            ));
        }

        let relay_ip: IpAddr = match reply[3] {
            0x01 => {
                let mut raw = [0u8; 4];
                tcp.read_exact(&mut raw).await?;
                IpAddr::V4(Ipv4Addr::from(raw))
            }
            0x04 => {
                let mut raw = [0u8; 16];
                tcp.read_exact(&mut raw).await?;
                IpAddr::V6(Ipv6Addr::from(raw))
            }
            0x03 => {
                let len = tcp.read_u8().await? as usize;
                let mut raw = vec![0u8; len];
                tcp.read_exact(&mut raw).await?;
                let text = std::str::from_utf8(&raw).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 SOCKS5 relay host")
                })?;
                text.parse::<IpAddr>().unwrap_or(proxy_addr.ip())
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SOCKS5 UDP associate unknown ATYP {other}"),
                ));
            }
        };

        let mut port_buf = [0u8; 2];
        tcp.read_exact(&mut port_buf).await?;
        let relay_port = u16::from_be_bytes(port_buf);
        let final_ip = if relay_ip.is_unspecified() {
            proxy_addr.ip()
        } else {
            relay_ip
        };
        let relay_addr = SocketAddr::new(final_ip, relay_port);

        let bind_addr: SocketAddr = match final_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let udp = UdpSocket::bind(bind_addr).await?;
        udp.connect(relay_addr).await?;

        Ok(Self {
            _control: tcp,
            udp,
            relay_addr,
        })
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let packet = encode_udp_packet(payload, target);
        self.udp.send(&packet).await
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut buf = vec![0u8; out.len() + 24];
        self.recv_from_with_scratch(out, &mut buf).await
    }

    pub async fn recv_from_with_scratch(
        &self,
        out: &mut [u8],
        scratch: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            let n = self.udp.recv(scratch).await?;
            if let Some((src, payload)) = decode_udp_packet(&scratch[..n]) {
                let copy_len = payload.len().min(out.len());
                out[..copy_len].copy_from_slice(&payload[..copy_len]);
                return Ok((copy_len, src));
            }
        }
    }
}

/// Encodes an RFC 1928 SOCKS5 UDP datagram header around `payload`.
#[allow(dead_code)]
pub fn encode_udp_packet(payload: &[u8], target: SocketAddr) -> Vec<u8> {
    let addr_len = match target.ip() {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let mut out = Vec::with_capacity(4 + addr_len + 2 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match target.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes an RFC 1928 SOCKS5 UDP datagram header, returning `(source, payload)`.
/// Rejects fragmented packets (`FRAG != 0`), truncated headers, and unknown ATYPs.
#[allow(dead_code)]
pub fn decode_udp_packet(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if packet.len() < 7 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let (ip, offset) = match packet[3] {
        0x01 => {
            if packet.len() < 10 {
                return None;
            }
            let raw: [u8; 4] = packet[4..8].try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(raw)), 8)
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let raw: [u8; 16] = packet[4..20].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(raw)), 20)
        }
        0x03 => {
            let len = packet[4] as usize;
            if packet.len() < 5 + len + 2 {
                return None;
            }
            let text = std::str::from_utf8(&packet[5..5 + len]).ok()?;
            let ip: IpAddr = text.parse().ok()?;
            (ip, 5 + len)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let start = offset + 2;
    if start >= packet.len() {
        return None;
    }
    Some((SocketAddr::new(ip, port), &packet[start..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_ipv4_and_ipv6_socks5_udp_frames() {
        let v4: SocketAddr = "162.159.192.1:2408".parse().unwrap();
        let pkt4 = encode_udp_packet(b"hello-wg", v4);
        let (addr4, body4) = decode_udp_packet(&pkt4).unwrap();
        assert_eq!(addr4, v4);
        assert_eq!(body4, b"hello-wg");

        let v6: SocketAddr = "[2606:4700:d0::a29f:c001]:2408".parse().unwrap();
        let pkt6 = encode_udp_packet(b"wg-v6", v6);
        let (addr6, body6) = decode_udp_packet(&pkt6).unwrap();
        assert_eq!(addr6, v6);
        assert_eq!(body6, b"wg-v6");

        // Reject fragmented or truncated datagrams.
        assert!(decode_udp_packet(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53, 9]).is_none());
        assert!(decode_udp_packet(&[0, 0, 0, 1, 1, 2]).is_none());
    }
}
