#!/usr/bin/env python3
"""refresh_vless_pool.py — Fail-safe harvester & UDP-first verifier for sing-box SOCKS5 pools.

Optionally runs harvest_v2ray.py to pull fresh VLESS/VMess/Trojan/SS candidates,
validates batches with `sing-box check` (binary-splitting only failing batches instead
of spawning thousands of subprocesses), tests real SOCKS5 UDP ASSOCIATE + DNS
(1.1.1.1:53 with txid/QR check), prioritizes unique server IPs/hosts for egress
diversity, and atomically swaps vless_pool.json + vless_proxies.txt + udp_proxies.txt.

All paths are configurable via environment variables:
  OPENCODE2API_VPN_DIR  Base directory (default: /opt/opencode2api-vpn)
  SING_BOX_BIN          Path to sing-box binary (default: $PATH or $BASE/bin/sing-box)
  PROXY_FILE            Output proxy list (default: /etc/opencode2api/vless_proxies.txt)
  UDP_FILE              Output UDP proxy list (default: /etc/opencode2api/udp_proxies.txt)
  VLESS_POOL_SERVICE    systemd unit to restart (default: oc-vless-pool.service)
  LAN_BIND_IP           Optional extra LAN bind IP for SOCKS5 inbounds (default: disabled)
"""
import argparse
import concurrent.futures
try:
    import fcntl
except ImportError:
    fcntl = None
import ipaddress
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = os.environ.get("OPENCODE2API_VPN_DIR", "/opt/opencode2api-vpn")
BIN = os.environ.get("SING_BOX_BIN", shutil.which("sing-box") or os.path.join(BASE, "bin", "sing-box"))
HARVEST = os.path.join(BASE, "harvest_v2ray.py")
OUTBOUNDS_P = os.path.join(BASE, "configs", "outbounds.json")
VERIFIED_P = os.path.join(BASE, "state", "vless_pool_verified.json")
POOL_CFG = os.path.join(BASE, "state", "vless_pool.json")
PROXY_FILE = os.environ.get("PROXY_FILE", "/etc/opencode2api/vless_proxies.txt")
UDP_FILE = os.environ.get("UDP_FILE", "/etc/opencode2api/udp_proxies.txt")
def _try_lock(fd, nonblock=True):
    if fcntl is None:
        return True
    flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblock else 0)
    try:
        fcntl.flock(fd, flags)
        return True
    except BlockingIOError:
        return False


def _stop_pid_file(pid_path):
    if not os.path.exists(pid_path):
        return
    try:
        pid = int(open(pid_path, "r", encoding="utf-8").read().strip())
    except Exception:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    try:
        os.unlink(pid_path)
    except OSError:
        pass


def _start_or_restart_pool():
    use_systemd = os.name != "nt" and shutil.which("systemctl") is not None and os.path.isdir("/run/systemd/system")
    if use_systemd:
        subprocess.run(["systemctl", "restart", VLESS_POOL_SERVICE], check=True)
        return True
    pid_path = os.path.join(BASE, "state", "sing-box.pid")
    _stop_pid_file(pid_path)
    log_path = os.path.join(BASE, "state", "sing-box.log")
    log_f = open(log_path, "ab")
    kwargs = {"stdout": log_f, "stderr": log_f, "stdin": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen([BIN, "run", "-c", POOL_CFG], **kwargs)
    with open(pid_path, "w", encoding="utf-8") as f:
        f.write(str(proc.pid))
    return False


LOCK_FILE = os.environ.get("REFRESH_LOCK_FILE", os.path.join(BASE, "state", "oc-vless-refresh.lock") if os.name == "nt" else "/var/lock/oc-vless-refresh.lock")
UDP_LOCK_FILE = os.environ.get("UDP_LOCK_FILE", os.path.join(BASE, "state", "oc-udp-rescan.lock") if os.name == "nt" else "/var/lock/oc-udp-rescan.lock")
VLESS_POOL_SERVICE = os.environ.get("VLESS_POOL_SERVICE", "oc-vless-pool.service")
LAN_BIND_IP = os.environ.get("LAN_BIND_IP", "").strip()
PORT_START = int(os.environ.get("POOL_PORT_START", "10811"))
DEFAULT_MAX_POOL = 1800
MIN_SAFE = 200
E2E_CHUNK = 400
UDP_WORKERS = 32
CF_SHARED_PREFIXES = ("104.18.", "104.21.", "172.67.")


def is_allowed_server(srv):
    if not isinstance(srv, str):
        return False
    s = srv.strip()
    if not s or len(s) > 253 or any(c.isspace() or ord(c) < 32 for c in s):
        return False
    low = s.lower()
    if low == "localhost" or low.endswith(".local") or low.endswith(".localhost"):
        return False
    if s.startswith(CF_SHARED_PREFIXES):
        return False
    try:
        ip = ipaddress.ip_address(s.strip("[]"))
        # Block loopback, private, link-local, multicast, unspecified, and CGNAT (100.64.0.0/10).
        if not ip.is_global:
            return False
    except ValueError:
        pass
    return True


def valid_port(p):
    try:
        n = int(p)
        return n if 1 <= n <= 65535 else 0
    except (TypeError, ValueError):
        return 0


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
    return resp[offset:offset + 2] == txid and (resp[offset + 2] & 0x80) == 0x80


def normalise(ob, tag="o"):
    ob = json.loads(json.dumps(ob))
    ob["tag"] = tag
    tls = ob.get("tls")
    if tls and (tls.get("enabled") or tls.get("reality", {}).get("enabled")):
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
        ob["tls"] = tls
    return ob


def tcp_ok(ob):
    t0 = time.monotonic()
    try:
        with socket.create_connection((ob["server"], int(ob["server_port"])), timeout=1.0):
            return (time.monotonic() - t0, ob)
    except Exception:
        return None


def filter_valid_outbounds(obs, td, prefix="chk"):
    """Validate outbounds in batches via `sing-box check`; binary-split only bad batches."""
    if not obs:
        return []
    inbounds = [
        {"type": "socks", "tag": f"i{i}", "listen": "127.0.0.1", "listen_port": 31000 + (i % 10000)}
        for i in range(len(obs))
    ]
    outbounds = [normalise(ob, f"o{i}") for i, ob in enumerate(obs)]
    rules = [{"inbound": [f"i{i}"], "outbound": f"o{i}"} for i in range(len(obs))]
    cfg_path = os.path.join(td, f"{prefix}_{len(obs)}.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(
            {"log": {"level": "error"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}},
            f,
        )
    try:
        r = subprocess.run([BIN, "check", "-c", cfg_path], capture_output=True, text=True, timeout=15)
        ok = r.returncode == 0
    except Exception:
        ok = False
    finally:
        try:
            os.unlink(cfg_path)
        except OSError:
            pass
    if ok:
        return obs
    if len(obs) == 1:
        return []
    mid = len(obs) // 2
    return (
        filter_valid_outbounds(obs[:mid], td, f"{prefix}L")
        + filter_valid_outbounds(obs[mid:], td, f"{prefix}R")
    )


def port_free(p):
    with socket.socket() as s:
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return True
        except OSError:
            return False


def pick_base(n):
    for base in range(36000, 58000, 600):
        if all(port_free(base + i) for i in range(n)):
            return base
    return None


def probe_udp_dns(port, ob, timeout=2.5):
    tcp = None
    udp = None
    t0 = time.monotonic()
    try:
        tcp = socket.create_connection(("127.0.0.1", port), timeout=timeout)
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
            relay_ip = "127.0.0.1"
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
            ms = int((time.monotonic() - t0) * 1000)
            return {
                "ms": ms,
                "server": ob.get("server"),
                "port": int(ob.get("server_port")),
                "type": ob.get("type", "vless"),
                "udp": True,
                "ob": ob,
            }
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
    ap.add_argument("--no-fetch", action="store_true", help="Skip harvest_v2ray.py fetch")
    ap.add_argument("--max-probe", type=int, default=6000, help="Max TCP-alive fresh candidates to probe")
    ap.add_argument("--max-pool", type=int, default=DEFAULT_MAX_POOL, help="Max live UDP exits to keep")
    ap.add_argument("--target-pool", type=int, default=DEFAULT_MAX_POOL, help="Stop probing once this many UDP exits pass")
    ap.add_argument("--min-safe", type=int, default=MIN_SAFE, help="Minimum floor to replace existing pool")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    os.makedirs(os.path.dirname(VERIFIED_P), exist_ok=True)
    os.makedirs(os.path.dirname(PROXY_FILE), exist_ok=True)
    os.makedirs(os.path.dirname(UDP_FILE), exist_ok=True)
    with open(LOCK_FILE, "w") as lock_fd:
        if not _try_lock(lock_fd, nonblock=True):
            print("Another refresh_vless_pool.py run is active; skipping.")
            return 0

        if not args.no_fetch and os.path.exists(HARVEST):
            print("Fetching fresh VLESS lists via harvest_v2ray.py ...", flush=True)
            try:
                r = subprocess.run(["python3", HARVEST, "fetch"], capture_output=True, text=True, timeout=300)
                print("harvest rc:", r.returncode, (r.stdout or "").strip()[-200:], flush=True)
            except Exception as e:
                print(f"harvest warning: {e}; continuing with cached outbounds.json", flush=True)

        seed_obs = []
        seen_key = set()
        if os.path.exists(VERIFIED_P):
            try:
                with open(VERIFIED_P, "r", encoding="utf-8") as f:
                    seed_data = json.load(f)
                for x in seed_data:
                    ob = x.get("ob")
                    srv = ob.get("server") if isinstance(ob, dict) else None
                    prt = valid_port(ob.get("server_port")) if isinstance(ob, dict) else 0
                    if ob and is_allowed_server(srv) and prt:
                        key = f"{srv}:{prt}"
                        if key not in seen_key:
                            seen_key.add(key)
                            seed_obs.append(ob)
            except Exception:
                pass

        all_obs = []
        if os.path.exists(OUTBOUNDS_P):
            with open(OUTBOUNDS_P, "r", encoding="utf-8") as f:
                all_obs = json.load(f)
        fresh_pool = []
        for ob in all_obs:
            if not isinstance(ob, dict) or ob.get("type") not in ("vless", "vmess", "trojan", "shadowsocks"):
                continue
            srv = ob.get("server")
            prt = valid_port(ob.get("server_port"))
            if not is_allowed_server(srv) or not prt:
                continue
            key = f"{srv}:{prt}"
            if key in seen_key:
                continue
            seen_key.add(key)
            fresh_pool.append(ob)

        random.shuffle(fresh_pool)
        tcp_cap = max(args.max_probe * 2, 12000)
        tcp_sample = fresh_pool[:tcp_cap]
        t_tcp = time.monotonic()
        tcp_hits = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
            for res in ex.map(tcp_ok, tcp_sample):
                if res is not None:
                    tcp_hits.append(res)
        random.shuffle(tcp_hits)
        print(
            f"TCP alive: {len(tcp_hits)}/{len(tcp_sample)} in {time.monotonic()-t_tcp:.1f}s (seed={len(seed_obs)})",
            flush=True,
        )

        cands = seed_obs + [ob for _, ob in tcp_hits[:args.max_probe]]
        td = tempfile.mkdtemp(prefix="sb_ref_")
        winners = []
        seen_winner = set()
        try:
            valid_obs = []
            for ci in range(0, len(cands), E2E_CHUNK):
                valid_obs.extend(filter_valid_outbounds(cands[ci:ci + E2E_CHUNK], td, f"b{ci}"))
            print(f"sing-box check valid: {len(valid_obs)}/{len(cands)}", flush=True)
            if not valid_obs:
                print("ABORT: 0 valid outbounds; keeping existing pool untouched.")
                return 1

            chunk_total = (len(valid_obs) + E2E_CHUNK - 1) // E2E_CHUNK
            for ci in range(chunk_total):
                if len(winners) >= args.target_pool:
                    print(f"Reached target_pool={args.target_pool}; stopping probe early.", flush=True)
                    break
                chunk = valid_obs[ci * E2E_CHUNK:(ci + 1) * E2E_CHUNK]
                base_port = pick_base(len(chunk))
                if base_port is None:
                    print(f"WARN: no free port window for chunk {ci + 1}; skipping chunk.", flush=True)
                    continue
                inbounds, outbounds, rules = [], [], []
                for i, ob in enumerate(chunk):
                    inbounds.append({"type": "socks", "tag": f"in_{i}", "listen": "127.0.0.1", "listen_port": base_port + i})
                    outbounds.append(normalise(ob, f"out_{i}"))
                    rules.append({"inbound": [f"in_{i}"], "outbound": f"out_{i}"})
                bcfg = os.path.join(td, f"batch_{ci}.json")
                with open(bcfg, "w", encoding="utf-8") as f:
                    json.dump({"log": {"level": "error"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}}, f)
                berr = os.path.join(td, f"batch_{ci}.err")
                with open(berr, "w") as errf:
                    proc = subprocess.Popen([BIN, "run", "-c", bcfg], stdout=subprocess.DEVNULL, stderr=errf)
                    deadline = time.monotonic() + 20
                    ready = False
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            break
                        try:
                            with socket.create_connection(("127.0.0.1", base_port + len(chunk) - 1), timeout=0.3):
                                ready = True
                                break
                        except OSError:
                            time.sleep(0.15)
                    got = 0
                    try:
                        if ready:
                            with concurrent.futures.ThreadPoolExecutor(max_workers=UDP_WORKERS) as ex:
                                for res in ex.map(lambda t: probe_udp_dns(base_port + t[0], t[1], 2.5), enumerate(chunk)):
                                    if res is not None:
                                        wkey = f"{res['server']}:{res['port']}"
                                        if wkey not in seen_winner:
                                            seen_winner.add(wkey)
                                            winners.append(res)
                                            got += 1
                        else:
                            print(f"WARN: chunk {ci + 1}/{chunk_total} sing-box not ready; skipping.", flush=True)
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except Exception:
                            proc.kill()
                print(f"udp chunk {ci + 1}/{chunk_total}: tested={len(chunk)} ok={got} total={len(winners)}", flush=True)
        finally:
            shutil.rmtree(td, ignore_errors=True)

        # Sort by RTT; prefer unique server host/IP first for maximum WARP /64 diversity.
        winners.sort(key=lambda x: x["ms"])
        primary, secondary, seen_srv = [], [], set()
        for w in winners:
            srv = str(w["server"]).lower()
            if srv not in seen_srv:
                seen_srv.add(srv)
                primary.append(w)
            else:
                secondary.append(w)
        ordered = primary + secondary

        old_udp = 0
        if os.path.exists(UDP_FILE):
            with open(UDP_FILE, "r", encoding="utf-8") as f:
                old_udp = sum(1 for ln in f if ln.strip() and not ln.strip().startswith("#"))
        floor = max(args.min_safe, int(old_udp * 0.6)) if old_udp > 0 else args.min_safe
        print(
            f"Verified UDP+DNS exits: total={len(ordered)} unique_servers={len(primary)} "
            f"(max={args.max_pool}, floor={floor})",
            flush=True,
        )
        if len(ordered) < floor:
            print(f"FAIL-SAFE: only {len(ordered)} (<{floor}) passed; keeping existing pool untouched.")
            return 0

        chosen = ordered[:args.max_pool]
        tmp_ver = VERIFIED_P + ".tmp"
        with open(tmp_ver, "w", encoding="utf-8", newline="\n") as f:
            json.dump(chosen, f, indent=2)
            f.write("\n")
        os.replace(tmp_ver, VERIFIED_P)

        p_in, p_out, p_rules, plines = [], [], [], []
        for i, w in enumerate(chosen):
            port = PORT_START + i
            in_tags = [f"in_{i}"]
            p_in.append({"type": "socks", "tag": f"in_{i}", "listen": "127.0.0.1", "listen_port": port})
            if LAN_BIND_IP:
                in_tags.append(f"in_lan_{i}")
                p_in.append({"type": "socks", "tag": f"in_lan_{i}", "listen": LAN_BIND_IP, "listen_port": port})
            p_out.append(normalise(w["ob"], f"out_{i}"))
            p_rules.append({"inbound": in_tags, "outbound": f"out_{i}"})
            plines.append(f"socks5://127.0.0.1:{port}")

        tmp_cfg = POOL_CFG + ".tmp"
        with open(tmp_cfg, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"log": {"level": "error"}, "inbounds": p_in, "outbounds": p_out, "route": {"rules": p_rules}}, f, indent=2)
            f.write("\n")
        chk = subprocess.run([BIN, "check", "-c", tmp_cfg], capture_output=True, text=True)
        if chk.returncode != 0:
            os.unlink(tmp_cfg)
            print(f"FAIL-SAFE: final sing-box check failed ({chk.stderr.strip()[:200]}); keeping existing pool.")
            return 1
        os.replace(tmp_cfg, POOL_CFG)

        # Serialize UDP_FILE replacement against rescan_udp_proxies.py.
        with open(UDP_LOCK_FILE, "w") as udp_lock_fd:
            _try_lock(udp_lock_fd, nonblock=False)
            used_systemd = _start_or_restart_pool()
            ready_dl = time.monotonic() + 20
            last_port = PORT_START + len(chosen) - 1
            while time.monotonic() < ready_dl:
                try:
                    with socket.create_connection(("127.0.0.1", last_port), timeout=0.3):
                        if not used_systemd or subprocess.run(["systemctl", "is-active", "--quiet", VLESS_POOL_SERVICE]).returncode == 0:
                            break
                except OSError:
                    time.sleep(0.25)
            port_ok = False
            try:
                with socket.create_connection(("127.0.0.1", last_port), timeout=0.5):
                    port_ok = True
            except OSError:
                pass
            if not port_ok:
                raise RuntimeError(f"{VLESS_POOL_SERVICE} failed to bind port {last_port}; leaving proxy files untouched")
            new_pf = "\n".join(plines) + "\n"
            for target in (PROXY_FILE, UDP_FILE):
                tmp_t = target + ".tmp"
                with open(tmp_t, "w", encoding="utf-8", newline="\n") as f:
                    f.write(new_pf)
                os.replace(tmp_t, target)

        print(
            f"POOL REFRESHED OK: {len(chosen)} ALL-UDP exits ({min(len(primary), len(chosen))} unique servers) "
            f"on ports {PORT_START}-{last_port} (synced {PROXY_FILE} + {UDP_FILE})"
        )
        try:
            hz = urllib.request.urlopen("http://127.0.0.1:20129/healthz", timeout=8).read().decode()
            print("Post-swap /healthz:", hz)
        except Exception as e:
            print("Post-swap /healthz warning:", repr(e)[:160])
        return 0


if __name__ == "__main__":
    sys.exit(main())
