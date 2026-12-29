#!/usr/bin/env python3
"""Harvest VMess/VLESS/Trojan/SS configs and turn them into sing-box outbounds.

Public v2ray subscription lists provide hundreds of distinct egress nodes, which
is what powers WARP registration and SOCKS5 UDP relay diversity.

Usage:
  OPENCODE2API_VPN_DIR=/opt/opencode2api-vpn python3 harvest_v2ray.py fetch
  python3 harvest_v2ray.py status
"""

import base64
import concurrent.futures
import json
import os
import sys
import urllib.parse
import urllib.request

BASE = os.environ.get("OPENCODE2API_VPN_DIR", "/opt/opencode2api-vpn")
CFG = os.path.join(BASE, "configs")
OUTBOUNDS = os.path.join(CFG, "outbounds.json")

# Public subscription repos rot over time; override or extend via SUB_SOURCES_FILE if needed.
SOURCES = [
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt",
    "https://radarhub.top/v2ray.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/Peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/mix.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/ermaozi01/free_clash_vpn/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/all",
]


def load_sources():
    extra = os.environ.get("SUB_SOURCES_FILE", "").strip()
    if extra and os.path.exists(extra):
        with open(extra, "r", encoding="utf-8") as f:
            custom = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        if custom:
            return custom
    return SOURCES


def get(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def parse_vmess(uri):
    try:
        j = json.loads(b64d(uri[8:]).decode("utf-8", "replace"))
    except Exception:
        return None
    host = j.get("add")
    port = j.get("port")
    if not host or not port:
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    net = (j.get("net") or "tcp").lower()
    raw_tls = j.get("tls")
    tls = raw_tls is True or str(raw_tls).lower() in ("tls", "reality")
    out = {
        "type": "vmess",
        "tag": None,
        "server": host,
        "server_port": port,
        "uuid": j.get("id"),
        "security": j.get("scy") or "auto",
        "alter_id": int(j.get("aid") or 0),
    }
    if tls:
        out["tls"] = {
            "enabled": True,
            "server_name": j.get("sni") or j.get("host") or host,
            "insecure": True,
        }
    if net == "ws":
        out["transport"] = {
            "type": "ws",
            "path": j.get("path") or "/",
            "headers": {"Host": j.get("host") or host},
        }
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": j.get("path") or ""}
    elif net == "h2":
        out["transport"] = {
            "type": "http",
            "host": [j.get("host") or host],
            "path": j.get("path") or "/",
        }
    return out


def parse_vless(uri):
    try:
        u = urllib.parse.urlparse(uri)
        uuid = u.username
        host = u.hostname
        port = u.port
        q = urllib.parse.parse_qs(u.query)
    except Exception:
        return None
    if not (uuid and host and port):
        return None
    sec = (q.get("security", [""])[0] or "").lower()
    net = (q.get("type", ["tcp"])[0] or "tcp").lower()
    out = {
        "type": "vless",
        "tag": None,
        "server": host,
        "server_port": port,
        "uuid": uuid,
    }
    if q.get("flow", [""])[0]:
        out["flow"] = q["flow"][0]
    if sec in ("tls", "reality"):
        tls = {
            "enabled": True,
            "server_name": q.get("sni", [host])[0],
            "insecure": True,
        }
        if sec == "reality":
            tls["reality"] = {
                "enabled": True,
                "public_key": q.get("pbk", [""])[0],
                "short_id": q.get("sid", [""])[0],
            }
        out["tls"] = tls
    if net == "ws":
        out["transport"] = {
            "type": "ws",
            "path": q.get("path", ["/"])[0],
            "headers": {"Host": q.get("host", [host])[0]},
        }
    elif net == "grpc":
        out["transport"] = {
            "type": "grpc",
            "service_name": q.get("serviceName", [""])[0],
        }
    return out


def parse_trojan(uri):
    try:
        u = urllib.parse.urlparse(uri)
        pw = u.username
        host = u.hostname
        port = u.port
        q = urllib.parse.parse_qs(u.query)
    except Exception:
        return None
    if not (pw and host and port):
        return None
    out = {
        "type": "trojan",
        "tag": None,
        "server": host,
        "server_port": port,
        "password": pw,
        "tls": {
            "enabled": True,
            "server_name": q.get("sni", [host])[0],
            "insecure": True,
        },
    }
    net = (q.get("type", ["tcp"])[0] or "tcp").lower()
    if net == "ws":
        out["transport"] = {
            "type": "ws",
            "path": q.get("path", ["/"])[0],
            "headers": {"Host": q.get("host", [host])[0]},
        }
    return out


def parse_shadowsocks(uri):
    try:
        if not uri.startswith("ss://"):
            return None
        body = uri[5:]
        if "@" in body:
            b64_part, rest = body.split("@", 1)
        else:
            b64_part, rest = body, None
        try:
            decoded = base64.b64decode(
                b64_part.strip() + "=" * (-len(b64_part.strip()) % 4)
            ).decode("utf-8", "replace")
        except Exception:
            return None
        if ":" not in decoded:
            return None
        method, password = decoded.split(":", 1)
        host, port = "", None
        if rest:
            hp = rest.split("#")[0]
            hp_parts = hp.split(":", 1)
            if len(hp_parts) == 2:
                host, port_str = hp_parts
                try:
                    port = int(port_str)
                except (ValueError, TypeError):
                    port = None
            else:
                host = hp
        if not host or port is None:
            return None
        return {
            "type": "shadowsocks",
            "tag": None,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password,
            "network": "tcp",
        }
    except Exception:
        return None


PARSERS = {
    "vmess://": parse_vmess,
    "vless://": parse_vless,
    "trojan://": parse_trojan,
    "ss://": parse_shadowsocks,
}


def fetch():
    os.makedirs(CFG, exist_ok=True)
    found = {}
    sources = load_sources()

    def _fetch_one(src):
        try:
            return src, get(src)
        except Exception as e:
            print(f"  source failed: {src.split('/')[2]} ({str(e)[:50]})", flush=True)
            return src, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        fetched = list(ex.map(_fetch_one, sources))
    for src, txt in fetched:
        if txt is None:
            continue
        lines = txt.splitlines()
        if not any(ln.strip().startswith(tuple(PARSERS)) for ln in lines):
            try:
                lines = b64d("".join(txt.split())).decode("utf-8", "replace").splitlines()
            except Exception:
                lines = []
        n = 0
        for ln in lines:
            ln = ln.strip()
            for prefix, fn in PARSERS.items():
                if ln.startswith(prefix):
                    ob = fn(ln)
                    if ob and ob.get("server") and ob.get("server_port"):
                        key = f"{ob['type']}:{ob['server']}:{ob['server_port']}"
                        if key not in found:
                            found[key] = ob
                            n += 1
                    break
        print(f"  {src.split('/')[2]:<42} +{n}")

    outbounds = []
    for i, (_key, ob) in enumerate(sorted(found.items())):
        ob["tag"] = f"out{i}"
        outbounds.append(ob)
    with open(OUTBOUNDS, "w", encoding="utf-8", newline="\n") as f:
        json.dump(outbounds, f, indent=1)
        f.write("\n")
    print(f"\ntotal distinct nodes: {len(outbounds)} -> {OUTBOUNDS}")

    by = {}
    for ob in outbounds:
        by[ob["type"]] = by.get(ob["type"], 0) + 1
    print("by type:", ", ".join(f"{k}={v}" for k, v in sorted(by.items())))


def status():
    if not os.path.exists(OUTBOUNDS):
        print("no outbounds yet -- run: harvest_v2ray.py fetch")
        return
    with open(OUTBOUNDS, "r", encoding="utf-8") as f:
        obs = json.load(f)
    by = {}
    for ob in obs:
        by[ob["type"]] = by.get(ob["type"], 0) + 1
    print(f"v2ray nodes: {len(obs)}")
    print("by type:", ", ".join(f"{k}={v}" for k, v in sorted(by.items())))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    fetch() if cmd == "fetch" else status()
