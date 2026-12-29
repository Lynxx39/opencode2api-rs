#!/usr/bin/env python3
"""rescan_udp_proxies.py — Fast, zero-downtime SOCKS5 UDP+DNS verifier.

Scans a SOCKS5 proxy list (default: /etc/opencode2api/vless_proxies.txt) using pure
sockets (SOCKS5 UDP ASSOCIATE + DNS A query for cloudflare.com to 1.1.1.1:53 with
strict txid/QR verification), sorts survivors by RTT, and atomically replaces
/etc/opencode2api/udp_proxies.txt ONLY when a safe floor of nodes pass.
opencode2api-rs hot-reloads udp_proxies.txt by mtime with zero restarts.
"""
import argparse
import concurrent.futures
try:
    import fcntl
except ImportError:
    fcntl = None
import os
import random
import socket
import struct
import sys
import time

PROXY_FILE = os.environ.get("PROXY_FILE", "/etc/opencode2api/vless_proxies.txt")
UDP_FILE = os.environ.get("UDP_FILE", "/etc/opencode2api/udp_proxies.txt")
LOCK_FILE = os.environ.get("UDP_LOCK_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state", "oc-udp-rescan.lock") if os.name == "nt" else "/var/lock/oc-udp-rescan.lock")
REFRESH_LOCK_FILE = os.environ.get("REFRESH_LOCK_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state", "oc-vless-refresh.lock") if os.name == "nt" else "/var/lock/oc-vless-refresh.lock")


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def verify_socks5_dns_reply(resp, txid):
    if len(resp) < 12 or resp[:3] != b"\x00\x00\x00":
        return False
    atyp = resp[3]
    if atyp == 1:
        offset = 10
    elif atyp == 4:
        offset = 22
    elif atyp == 3:
        if len(resp) < 5:
            return False
        offset = 5 + resp[4] + 2
    else:
        return False
    if len(resp) < offset + 4:
        return False
    # Match DNS transaction ID and verify QR=1 (response) flag.
    return resp[offset:offset + 2] == txid and (resp[offset + 2] & 0x80) == 0x80


def probe_socks5_udp_dns(line, timeout=2.5):
    hp = line.strip()
    if hp.startswith("socks5h://"):
        hp = hp[10:]
    elif hp.startswith("socks5://"):
        hp = hp[9:]
    elif hp.startswith("socks://"):
        hp = hp[8:]
    hp = hp.strip("/")
    if not hp or ":" not in hp:
        return None
    host, port_s = hp.rsplit(":", 1)
    host = host.strip("[]")
    try:
        port = int(port_s)
    except ValueError:
        return None
    if port < 1 or port > 65535:
        return None
    tcp = None
    udp = None
    t0 = time.monotonic()
    try:
        tcp = socket.create_connection((host, port), timeout=timeout)
        tcp.settimeout(timeout)
        tcp.sendall(b"\x05\x01\x00")
        if recv_exact(tcp, 2) != b"\x05\x00":
            return None
        tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = recv_exact(tcp, 4)
        if not hdr or hdr[0] != 5 or hdr[1] != 0:
            return None
        atyp = hdr[3]
        if atyp == 1:
            raw = recv_exact(tcp, 4)
            if not raw:
                return None
            relay_ip = socket.inet_ntop(socket.AF_INET, raw)
            fam = socket.AF_INET
        elif atyp == 4:
            raw = recv_exact(tcp, 16)
            if not raw:
                return None
            relay_ip = socket.inet_ntop(socket.AF_INET6, raw)
            fam = socket.AF_INET6
        elif atyp == 3:
            ln_b = recv_exact(tcp, 1)
            if not ln_b:
                return None
            host_b = recv_exact(tcp, ln_b[0])
            if not host_b:
                return None
            relay_ip = host_b.decode("utf-8", "ignore")
            fam = socket.AF_INET6 if ":" in relay_ip else socket.AF_INET
        else:
            return None
        pb = recv_exact(tcp, 2)
        if not pb:
            return None
        relay_port = struct.unpack("!H", pb)[0]
        if relay_port == 0:
            return None
        if relay_ip in ("0.0.0.0", "::"):
            relay_ip = host
        udp = socket.socket(fam, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        txid = struct.pack("!H", random.randint(1, 65535))
        dns_q = (
            txid
            + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + b"\x0acloudflare\x03com\x00\x00\x01\x00\x01"
        )
        pkt = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton("1.1.1.1")
            + struct.pack("!H", 53)
            + dns_q
        )
        udp.sendto(pkt, (relay_ip, relay_port))
        resp, _ = udp.recvfrom(512)
        if verify_socks5_dns_reply(resp, txid):
            rtt_ms = int((time.monotonic() - t0) * 1000)
            return (rtt_ms, line.strip())
    except Exception:
        return None
    finally:
        if udp is not None:
            try:
                udp.close()
            except Exception:
                pass
        if tcp is not None:
            try:
                tcp.close()
            except Exception:
                pass
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=PROXY_FILE)
    ap.add_argument("--output", default=UDP_FILE)
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--max-rtt-ms", type=int, default=1200, help="Drop UDP proxies slower than this RTT (0 disables)")
    ap.add_argument("--min-safe", type=int, default=200)
    args = ap.parse_args()

    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    with open(LOCK_FILE, "w") as lock_fd:
        if fcntl is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("Another rescan_udp_proxies.py run is active; skipping.")
                return 0

        # Skip if a full refresh_vless_pool.py run is already rebuilding the pool.
        if fcntl is not None and os.path.exists(REFRESH_LOCK_FILE):
            with open(REFRESH_LOCK_FILE, "r+") as rf_fd:
                try:
                    fcntl.flock(rf_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(rf_fd, fcntl.LOCK_UN)
                except BlockingIOError:
                    print("refresh_vless_pool.py is currently active; skipping rescan.")
                    return 0

        if not os.path.exists(args.input):
            print(f"Missing input proxy file: {args.input}", file=sys.stderr)
            return 1

        with open(args.input, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        if not lines:
            print("Input proxy file is empty; aborting safely.")
            return 1

        old_count = 0
        if os.path.exists(args.output):
            with open(args.output, "r", encoding="utf-8") as f:
                old_count = sum(1 for ln in f if ln.strip() and not ln.strip().startswith("#"))

        t0 = time.monotonic()
        hits = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(96, args.workers))) as ex:
            for res in ex.map(lambda l: probe_socks5_udp_dns(l, args.timeout), lines):
                if res is not None:
                    hits.append(res)
        hits.sort(key=lambda x: x[0])
        dt = time.monotonic() - t0

        seen = set()
        ordered = []
        dropped_slow = 0
        for rtt_ms, line in hits:
            if args.max_rtt_ms > 0 and rtt_ms > args.max_rtt_ms:
                dropped_slow += 1
                continue
            norm = line.replace("socks5h://", "socks5://")
            if norm not in seen:
                seen.add(norm)
                ordered.append(norm)

        floor = max(args.min_safe, int(old_count * 0.4)) if old_count > 0 else args.min_safe
        print(
            f"UDP+DNS scan complete: {len(ordered)}/{len(lines)} alive in {dt:.1f}s "
            f"(dropped_slow={dropped_slow}, max_rtt_ms={args.max_rtt_ms}, old={old_count}, floor={floor})",
            flush=True,
        )
        if len(ordered) < floor:
            print("FAIL-SAFE: alive count below floor; keeping existing udp_proxies.txt untouched.")
            return 0

        tmp = args.output + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(ordered) + "\n")
        os.replace(tmp, args.output)
        print(f"Updated {args.output} atomically with {len(ordered)} UDP-capable proxies.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
