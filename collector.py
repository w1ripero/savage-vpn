#!/usr/bin/env python3
"""
SAVAGE VPN collector.

Downloads public proxy subscription lists (plain text only, never executes
source code), parses / validates / deduplicates config URIs, filters
insecure + private + incomplete entries, then really tests candidates by
running sing-box locally and making an HTTPS request through each proxy
(Cloudflare trace endpoint, which also reports the exit country).

Honesty rule: tests run wherever this script runs (a GitHub Actions runner
or a local VM) -- that is NOT Iran unless the detected egress country is IR.
Outputs are labelled accordingly in status.json and the README. A config
that works from the test location may still be blocked by Iranian ISPs.

Stdlib only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import base64
import collections
import csv
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SING_BOX_VERSION = "1.14.13"
# sha256 of sing-box-1.14.13-linux-amd64.tar.gz from the official
# SagerNet/sing-box GitHub release (verified locally 2027-01-01).
SING_BOX_SHA256_AMD64 = "330664c1c5e10594ca2800a92365459afff3edaf1fae23d8231704f9c136bdb6"
TEST_URL = "https://www.cloudflare.com/cdn-cgi/trace"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
USER_AGENT = "SAVAGE-VPN-collector/2.0 (+https://github.com/w1ripero/savage-vpn)"

PROTOCOLS = ("vless", "vmess", "trojan", "ss", "hysteria2", "tuic")
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s\"'<>]+")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
FAKE_TLDS = {"local", "lan", "internal", "home", "corp", "onion", "example",
             "test", "invalid", "localhost", "chain", "fake", "localdomain"}
SS_METHODS = {
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}
VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305"}
FP_OK = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"}
TRANSPORTS_OK = {"tcp", "ws", "grpc", "http", "h2", "httpupgrade", "raw", ""}
PLACEHOLDER_SECRETS = {"password", "123456", "12345678", "test", "xxxx", "changeme", "admin"}


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def b64decode_loose(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def flag_emoji(cc: str) -> str:
    if not cc or len(cc) != 2 or not cc.isalpha() or cc == "XX":
        return "\U0001F310"  # globe
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc.upper())


def clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def parse_sources_yaml(path: Path) -> list[dict]:
    """Tiny parser for the exact sources.yaml shape shipped in this repo.
    Avoids a PyYAML dependency in CI."""
    sources, cur = [], None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.strip() == "sources:":
            continue
        m = re.match(r"^\s*-\s+([A-Za-z_]+):\s*(.*)$", line)
        if m:
            cur = {}
            sources.append(cur)
            key, val = m.groups()
        else:
            m = re.match(r"^\s+([A-Za-z_]+):\s*(.*)$", line)
            if not m or cur is None:
                continue
            key, val = m.groups()
        val = val.strip().strip('"').strip("'")
        if val.lower() in ("true", "false"):
            cur[key] = val.lower() == "true"
        elif re.fullmatch(r"-?\d+", val):
            cur[key] = int(val)
        else:
            cur[key] = val
    return [s for s in sources if s.get("enabled", True) and s.get("url")]


# --------------------------------------------------------------------------- #
# config model + parsing / validation
# --------------------------------------------------------------------------- #
@dataclass
class Config:
    raw: str
    protocol: str
    host: str
    port: int
    source: str = ""
    source_priority: int = 99
    source_weight: float = 1.0
    seen_sources: set = field(default_factory=set)
    security: str = "none"          # reality | tls | none
    transport: str = "tcp"
    sni: str = ""
    name: str = ""
    # protocol-specific parsed fields, used to build the sing-box outbound
    fields: dict = field(default_factory=dict)
    # test results
    rounds_ok: int = 0
    rounds_tried: int = 0
    latencies_ms: list = field(default_factory=list)
    exit_country: str = "XX"
    exit_ip: str = ""
    speed_mbps: float | None = None
    score: float = 0.0
    reject_reason: str = ""

    @property
    def cid(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()[:12]

    def canonical(self) -> str:
        f = self.fields
        cred = f.get("uuid") or f.get("password") or ""
        extra = "|".join(str(f.get(k, "")) for k in
                         ("method", "cipher", "flow", "path", "host_header",
                          "service_name", "public_key", "obfs_password"))
        return (f"{self.protocol}|{self.host.lower()}|{self.port}|{cred}|"
                f"{self.security}|{self.transport}|{self.sni.lower()}|{extra}")


class Reject(Exception):
    pass


def check_host(host: str) -> str:
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host or " " in host or "_" in host:
        raise Reject("bad_host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if (ip.is_private or ip.is_loopback or ip.is_link_local or
                ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            raise Reject("private_or_reserved_ip")
        return host
    if not HOST_RE.match(host):
        raise Reject("bad_host")
    tld = host.rsplit(".", 1)[-1]
    if tld in FAKE_TLDS or len(tld) < 2 or tld.isdigit():
        raise Reject("fake_or_local_host")
    if host in ("example.com", "example.org", "localhost"):
        raise Reject("placeholder_host")
    return host


def check_port(port) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError):
        raise Reject("bad_port")
    if not (1 <= p <= 65535):
        raise Reject("bad_port")
    return p


def check_insecure(params: dict):
    for k in ("allowinsecure", "insecure", "skip-cert-verify",
              "allow_insecure", "skipcertverify"):
        v = str(params.get(k, "")).lower()
        if v in ("1", "true", "yes"):
            raise Reject("insecure_tls_flag")


def split_host_port(authority_hostport: str):
    """host:port with optional [ipv6]:port"""
    hp = authority_hostport.strip()
    if hp.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", hp)
        if not m:
            raise Reject("bad_hostport")
        return m.group(1), m.group(2)
    if ":" not in hp:
        raise Reject("missing_port")
    host, _, port = hp.rpartition(":")
    return host, port


def norm_params(qs: str) -> dict:
    out = {}
    for k, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
        out[k.lower()] = v
    return out


def norm_transport(t: str) -> str:
    t = (t or "tcp").lower()
    if t in ("raw", ""):
        t = "tcp"
    if t not in TRANSPORTS_OK:
        raise Reject(f"unsupported_transport_{t}")
    return t


def parse_vless(uri: str) -> Config:
    rest = uri[len("vless://"):]
    rest, _, frag = rest.partition("#")
    main, _, qs = rest.partition("?")
    if "@" not in main:
        raise Reject("incomplete")
    uuid, _, hostport = main.rpartition("@")
    uuid = urllib.parse.unquote(uuid).strip()
    if not UUID_RE.match(uuid) or set(uuid.replace("-", "")) == {"0"}:
        raise Reject("bad_uuid")
    host, port = split_host_port(hostport)
    p = norm_params(qs)
    check_insecure(p)
    if p.get("encryption", "none") not in ("none", ""):
        raise Reject("bad_encryption")
    security = (p.get("security") or "none").lower()
    if security not in ("tls", "reality", "none", ""):
        raise Reject("bad_security")
    security = security or "none"
    flow = p.get("flow", "")
    if flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
        raise Reject("bad_flow")
    if flow and security == "none":
        raise Reject("flow_without_tls")
    host = check_host(host)
    sni = p.get("sni") or p.get("peer") or (host if not _is_ip(host) else "")
    cfg = Config(raw=uri, protocol="vless", host=host, port=check_port(port),
                 security=security, transport=norm_transport(p.get("type", "tcp")),
                 sni=sni, name=urllib.parse.unquote(frag))
    cfg.fields = {
        "uuid": uuid, "flow": flow, "fp": p.get("fp", ""),
        "alpn": p.get("alpn", ""), "path": p.get("path", "/"),
        "host_header": p.get("host", ""), "service_name": p.get("servicename", ""),
        "public_key": p.get("pbk", ""), "short_id": p.get("sid", ""),
        "spider_x": p.get("spx", ""),
    }
    if security == "reality" and len(cfg.fields["public_key"]) < 32:
        raise Reject("reality_missing_public_key")
    return cfg


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_vmess(uri: str) -> Config:
    payload = uri[len("vmess://"):].split("#")[0].strip()
    try:
        data = json.loads(b64decode_loose(payload).decode("utf-8", "ignore"))
    except Exception:
        raise Reject("vmess_bad_base64_json")
    if not isinstance(data, dict):
        raise Reject("vmess_bad_json")
    uuid = str(data.get("id") or "").strip()
    if not UUID_RE.match(uuid):
        raise Reject("bad_uuid")
    host = check_host(str(data.get("add") or ""))
    port = check_port(data.get("port"))
    cipher = str(data.get("scy") or "auto").lower()
    if cipher not in VMESS_CIPHERS:
        raise Reject("weak_or_unknown_cipher")
    tls = str(data.get("tls") or "").lower()
    security = "tls" if tls == "tls" else "none"
    if str(data.get("insecure") or data.get("allowInsecure") or "0") in ("1", "true"):
        raise Reject("insecure_tls_flag")
    try:
        aid = int(data.get("aid") or 0)
    except ValueError:
        aid = 0
    cfg = Config(raw=uri, protocol="vmess", host=host, port=port,
                 security=security,
                 transport=norm_transport(str(data.get("net") or "tcp")),
                 sni=str(data.get("sni") or data.get("host") or
                         (host if not _is_ip(host) else "")),
                 name=str(data.get("ps") or ""))
    cfg.fields = {
        "uuid": uuid, "cipher": cipher, "alter_id": aid,
        "path": str(data.get("path") or "/"),
        "host_header": str(data.get("host") or ""),
        "service_name": str(data.get("path") or ""),
        "fp": str(data.get("fp") or ""), "alpn": str(data.get("alpn") or ""),
        "vmess_json": data,
    }
    return cfg


def parse_trojan(uri: str) -> Config:
    rest = uri[len("trojan://"):]
    rest, _, frag = rest.partition("#")
    main, _, qs = rest.partition("?")
    if "@" not in main:
        raise Reject("incomplete")
    password, _, hostport = main.rpartition("@")
    password = urllib.parse.unquote(password)
    if len(password) < 3 or password.lower() in PLACEHOLDER_SECRETS:
        raise Reject("weak_password")
    host, port = split_host_port(hostport)
    p = norm_params(qs)
    check_insecure(p)
    security = (p.get("security") or "tls").lower()
    if security not in ("tls", "reality"):
        raise Reject("trojan_without_tls")
    host = check_host(host)
    cfg = Config(raw=uri, protocol="trojan", host=host, port=check_port(port),
                 security=security, transport=norm_transport(p.get("type", "tcp")),
                 sni=p.get("sni") or p.get("peer") or (host if not _is_ip(host) else ""),
                 name=urllib.parse.unquote(frag))
    cfg.fields = {
        "password": password, "fp": p.get("fp", ""), "alpn": p.get("alpn", ""),
        "path": p.get("path", "/"), "host_header": p.get("host", ""),
        "service_name": p.get("servicename", ""),
        "public_key": p.get("pbk", ""), "short_id": p.get("sid", ""),
    }
    if security == "reality" and len(cfg.fields["public_key"]) < 32:
        raise Reject("reality_missing_public_key")
    return cfg


def parse_ss(uri: str) -> Config:
    rest = uri[len("ss://"):]
    rest, _, frag = rest.partition("#")
    main, _, qs = rest.partition("?")
    p = norm_params(qs)
    check_insecure(p)
    if "@" in main:
        userinfo, _, hostport = main.rpartition("@")
        try:
            decoded = b64decode_loose(urllib.parse.unquote(userinfo)).decode()
        except Exception:
            decoded = urllib.parse.unquote(userinfo)
        if ":" not in decoded:
            # maybe userinfo was plain method:password already url-encoded
            raise Reject("ss_bad_userinfo")
        method, _, password = decoded.partition(":")
    else:
        try:
            decoded = b64decode_loose(main).decode()
        except Exception:
            raise Reject("ss_bad_base64")
        if "@" not in decoded:
            raise Reject("ss_incomplete")
        cred, _, hostport = decoded.rpartition("@")
        method, _, password = cred.partition(":")
    method = method.strip().lower()
    password = password.strip()
    if method not in SS_METHODS:
        raise Reject("ss_weak_or_unknown_method")
    if len(password) < 3 or password.lower() in PLACEHOLDER_SECRETS:
        raise Reject("weak_password")
    host, port = split_host_port(hostport)
    host = check_host(host)
    plugin = p.get("plugin", "")
    plugin_name, _, plugin_opts = plugin.partition(";")
    if plugin_name and plugin_name not in ("obfs-local", "obfs", "v2ray-plugin"):
        raise Reject("ss_unsupported_plugin")
    cfg = Config(raw=uri, protocol="ss", host=host, port=check_port(port),
                 security="none", transport="tcp",
                 name=urllib.parse.unquote(frag))
    cfg.fields = {"method": method, "password": password,
                  "plugin": plugin_name, "plugin_opts": plugin_opts}
    return cfg


def parse_hysteria2(uri: str) -> Config:
    rest = re.sub(r"^(hysteria2|hy2)://", "", uri)
    rest, _, frag = rest.partition("#")
    main, _, qs = rest.partition("?")
    if "@" not in main:
        raise Reject("incomplete")
    password, _, hostport = main.rpartition("@")
    password = urllib.parse.unquote(password)
    if len(password) < 3:
        raise Reject("weak_password")
    # hostport may be host:port or host:port-range / host:mport style
    host = port = None
    try:
        host, port = split_host_port(hostport)
        port = check_port(port)
    except Reject:
        m = re.match(r"^(.+):(\d+)-(\d+)$", hostport)
        if not m:
            raise
        host, port = m.group(1), check_port(m.group(2))
    p = norm_params(qs)
    check_insecure(p)
    host = check_host(host)
    obfs = p.get("obfs", "")
    if obfs and obfs != "salamander":
        raise Reject("hy2_unknown_obfs")
    if obfs == "salamander" and not p.get("obfs-password"):
        raise Reject("hy2_obfs_missing_password")
    cfg = Config(raw=uri, protocol="hysteria2", host=host, port=port,
                 security="tls", transport="udp",
                 sni=p.get("sni") or (host if not _is_ip(host) else ""),
                 name=urllib.parse.unquote(frag))
    cfg.fields = {"password": password, "obfs": obfs,
                  "obfs_password": p.get("obfs-password", ""),
                  "mport": p.get("mport", ""), "alpn": p.get("alpn", "h3")}
    return cfg


def parse_tuic(uri: str) -> Config:
    rest = uri[len("tuic://"):]
    rest, _, frag = rest.partition("#")
    main, _, qs = rest.partition("?")
    if "@" not in main:
        raise Reject("incomplete")
    cred, _, hostport = main.rpartition("@")
    cred = urllib.parse.unquote(cred)
    if ":" not in cred:
        raise Reject("tuic_missing_password")
    uuid, _, password = cred.partition(":")
    if not UUID_RE.match(uuid.strip()) or len(password) < 3:
        raise Reject("tuic_bad_credential")
    host, port = split_host_port(hostport)
    p = norm_params(qs)
    check_insecure(p)
    host = check_host(host)
    cc = p.get("congestion_control", "bbr").lower()
    if cc not in ("bbr", "cubic", "new_reno"):
        cc = "bbr"
    cfg = Config(raw=uri, protocol="tuic", host=host, port=check_port(port),
                 security="tls", transport="udp",
                 sni=p.get("sni") or (host if not _is_ip(host) else ""),
                 name=urllib.parse.unquote(frag))
    cfg.fields = {"uuid": uuid.strip(), "password": password,
                  "congestion_control": cc,
                  "udp_relay_mode": p.get("udp_relay_mode", "native"),
                  "alpn": p.get("alpn", "h3")}
    return cfg


PARSERS = {"vless": parse_vless, "vmess": parse_vmess, "trojan": parse_trojan,
           "ss": parse_ss, "hysteria2": parse_hysteria2, "hy2": parse_hysteria2,
           "tuic": parse_tuic}


def parse_uri(uri: str) -> Config:
    uri = uri.strip().strip(",;")
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in PARSERS:
        raise Reject("unknown_scheme")
    if len(uri) > 4096:
        raise Reject("uri_too_long")
    return PARSERS[scheme](uri)


# --------------------------------------------------------------------------- #
# fetching + extraction
# --------------------------------------------------------------------------- #
def fetch_text(url: str, timeout: int = 30, max_bytes: int = 6_000_000) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        data = data[:max_bytes]
    return data.decode("utf-8", "ignore")


def extract_uris(text: str) -> list[str]:
    """Plain lines, embedded URIs, or a whole-file base64 subscription."""
    uris = URI_RE.findall(text)
    if uris:
        return uris
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 40 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        try:
            decoded = b64decode_loose(compact).decode("utf-8", "ignore")
            return URI_RE.findall(decoded)
        except Exception:
            return []
    return []


def collect(sources: list[dict]) -> tuple[list[Config], dict]:
    stats = {"sources": {}, "reject_reasons": collections.Counter(),
             "raw_uris": 0, "parsed_ok": 0}
    by_key: dict[str, Config] = {}
    for src in sorted(sources, key=lambda s: s.get("priority", 99)):
        name = src.get("name", src["url"])
        sstat = {"url": src["url"], "fetched": False, "raw_uris": 0,
                 "accepted": 0, "error": ""}
        stats["sources"][name] = sstat
        try:
            text = fetch_text(src["url"])
            sstat["fetched"] = True
        except Exception as e:  # one dead source must not kill the run
            sstat["error"] = f"{type(e).__name__}: {e}"[:200]
            print(f"  ! source {name}: {sstat['error']}")
            continue
        uris = extract_uris(text)
        sstat["raw_uris"] = len(uris)
        stats["raw_uris"] += len(uris)
        cap = int(src.get("max_configs", 500))
        accepted_here = 0
        for uri in uris:
            if accepted_here >= cap:
                break
            try:
                cfg = parse_uri(uri)
            except Reject as r:
                stats["reject_reasons"][str(r)] += 1
                continue
            except Exception:
                stats["reject_reasons"]["parse_error"] += 1
                continue
            stats["parsed_ok"] += 1
            accepted_here += 1
            key = cfg.canonical()
            if key in by_key:
                by_key[key].seen_sources.add(name)
                continue
            cfg.source = name
            cfg.source_priority = int(src.get("priority", 99))
            cfg.source_weight = float(src.get("weight", 1))
            cfg.seen_sources = {name}
            by_key[key] = cfg
        sstat["accepted"] = accepted_here
        print(f"  + {name}: {len(uris)} raw, {accepted_here} accepted (cap {cap})")
    return list(by_key.values()), stats


# --------------------------------------------------------------------------- #
# pre-score + test-pool selection (diversity caps)
# --------------------------------------------------------------------------- #
def security_points(cfg: Config) -> float:
    """0..10, also used inside the final score."""
    if cfg.security == "reality":
        return 10.0
    if cfg.protocol in ("hysteria2", "tuic"):
        return 9.0
    if cfg.security == "tls" and cfg.protocol in ("vless", "trojan"):
        return 8.0
    if cfg.security == "tls" and cfg.protocol == "vmess":
        return 7.0
    if cfg.protocol == "ss":
        return 7.0
    return 1.0  # plaintext vless/vmess


def pre_score(cfg: Config) -> float:
    s = security_points(cfg) * 3
    s += cfg.source_weight * 2
    s += min(len(cfg.seen_sources) - 1, 4) * 2
    if cfg.port == 443:
        s += 4
    if cfg.transport in ("ws", "grpc", "httpupgrade"):
        s += 3
    if cfg.host.endswith((".workers.dev", ".pages.dev")):
        s += 2  # CDN-fronted, often reachable
    return s


def select_test_pool(configs: list[Config], limit: int) -> list[Config]:
    ranked = sorted(configs, key=lambda c: (-pre_score(c), c.cid))
    pool, host_n, hostport_n, net24_n, proto_n = [], collections.Counter(), \
        collections.Counter(), collections.Counter(), collections.Counter()
    # soft protocol ceilings so ss/vmess cannot crowd out reality/hy2
    proto_cap = {"vless": 0.45, "vmess": 0.20, "trojan": 0.20, "ss": 0.25,
                 "hysteria2": 0.15, "tuic": 0.10}
    in_pool = set()
    for relax in (1, 2, 4, 100):
        for cfg in ranked:
            if len(pool) >= limit:
                return pool
            if id(cfg) in in_pool:
                continue
            net24 = ".".join(cfg.host.split(".")[:3]) if _is_ip(cfg.host) else cfg.host
            if host_n[cfg.host] >= 3 * relax:
                continue
            if hostport_n[(cfg.host, cfg.port)] >= 2 * relax:
                continue
            if net24_n[net24] >= 5 * relax:
                continue
            if proto_n[cfg.protocol] >= max(10, int(limit * proto_cap[cfg.protocol])) * relax:
                continue
            pool.append(cfg)
            in_pool.add(id(cfg))
            host_n[cfg.host] += 1
            hostport_n[(cfg.host, cfg.port)] += 1
            net24_n[net24] += 1
            proto_n[cfg.protocol] += 1
    return pool


# --------------------------------------------------------------------------- #
# sing-box outbound building + real proxy testing
# --------------------------------------------------------------------------- #
def tls_block(cfg: Config, default_alpn=None) -> dict:
    f = cfg.fields
    tls = {"enabled": True, "insecure": False}
    if cfg.sni:
        tls["server_name"] = cfg.sni
    alpn = [a for a in re.split(r"[,]", f.get("alpn", "") or "") if a]
    if alpn:
        tls["alpn"] = alpn
    elif default_alpn:
        tls["alpn"] = default_alpn
    fp = (f.get("fp") or "").lower()
    if fp in FP_OK:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if cfg.security == "reality":
        reality = {"enabled": True, "public_key": f.get("public_key", "")}
        sid = f.get("short_id", "")
        if sid and re.fullmatch(r"[0-9a-fA-F]+", sid) and len(sid) % 2 == 0 and len(sid) <= 16:
            reality["short_id"] = sid
        tls["reality"] = reality
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    return tls


def transport_block(cfg: Config):
    f = cfg.fields
    t = cfg.transport
    if t == "ws":
        tr = {"type": "ws", "path": f.get("path") or "/"}
        if f.get("host_header"):
            tr["headers"] = {"Host": f["host_header"]}
        return tr
    if t == "grpc":
        return {"type": "grpc", "service_name": f.get("service_name") or ""}
    if t in ("http", "h2"):
        tr = {"type": "http", "path": f.get("path") or "/"}
        if f.get("host_header"):
            tr["host"] = [h.strip() for h in f["host_header"].split(",") if h.strip()]
        return tr
    if t == "httpupgrade":
        tr = {"type": "httpupgrade", "path": f.get("path") or "/"}
        if f.get("host_header"):
            tr["host"] = f["host_header"]
        return tr
    return None


def outbound(cfg: Config, tag: str) -> dict:
    f = cfg.fields
    base = {"tag": tag, "server": cfg.host, "server_port": cfg.port}
    if cfg.protocol == "vless":
        ob = {**base, "type": "vless", "uuid": f["uuid"]}
        if f.get("flow"):
            ob["flow"] = f["flow"]
        if cfg.security in ("tls", "reality"):
            ob["tls"] = tls_block(cfg)
        tr = transport_block(cfg)
        if tr:
            ob["transport"] = tr
        return ob
    if cfg.protocol == "vmess":
        ob = {**base, "type": "vmess", "uuid": f["uuid"],
              "security": f.get("cipher", "auto"),
              "alter_id": int(f.get("alter_id", 0))}
        if cfg.security == "tls":
            ob["tls"] = tls_block(cfg)
        tr = transport_block(cfg)
        if tr:
            ob["transport"] = tr
        return ob
    if cfg.protocol == "trojan":
        ob = {**base, "type": "trojan", "password": f["password"],
              "tls": tls_block(cfg)}
        tr = transport_block(cfg)
        if tr:
            ob["transport"] = tr
        return ob
    if cfg.protocol == "ss":
        ob = {**base, "type": "shadowsocks", "method": f["method"],
              "password": f["password"]}
        if f.get("plugin"):
            ob["plugin"] = f["plugin"]
            if f.get("plugin_opts"):
                ob["plugin_opts"] = f["plugin_opts"]
        return ob
    if cfg.protocol == "hysteria2":
        ob = {**base, "type": "hysteria2", "password": f["password"],
              "tls": tls_block(cfg, default_alpn=["h3"])}
        if f.get("obfs") == "salamander":
            ob["obfs"] = {"type": "salamander", "password": f["obfs_password"]}
        mport = f.get("mport", "")
        m = re.fullmatch(r"(\d+)-(\d+)", mport or "")
        if m:
            ob["server_ports"] = [f"{m.group(1)}:{m.group(2)}"]
        return ob
    if cfg.protocol == "tuic":
        return {**base, "type": "tuic", "uuid": f["uuid"],
                "password": f["password"],
                "congestion_control": f.get("congestion_control", "bbr"),
                "udp_relay_mode": f.get("udp_relay_mode", "native"),
                "tls": tls_block(cfg, default_alpn=["h3"])}
    raise ValueError(cfg.protocol)


def free_port_block(n: int) -> int:
    socks = []
    try:
        for _ in range(n):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        ports = sorted(s.getsockname()[1] for s in socks)
        # need a contiguous-ish block; caller uses the actual port list
        return ports
    finally:
        for s in socks:
            s.close()


def curl_through(port: int, url: str, timeout: int):
    """HTTPS request through the local SOCKS inbound.
    Returns (ok, ms, body, bytes_downloaded)."""
    cmd = ["curl", "-sS", "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "--connect-timeout", str(timeout),
           "-w", "\n__META__ %{http_code} %{time_total} %{size_download}", url]
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout + 5, env=env)
    except subprocess.TimeoutExpired:
        return False, timeout * 1000.0, "", 0
    body, _, meta = r.stdout.rpartition("__META__")
    parts = meta.split()
    if len(parts) < 2:
        return False, timeout * 1000.0, "", 0
    code, ttotal = parts[0], float(parts[1])
    size = int(float(parts[2])) if len(parts) > 2 else 0
    return code == "200", ttotal * 1000.0, body, size


class Tester:
    def __init__(self, sing_box: str, concurrency: int = 20, timeout: int = 8,
                 batch: int = 40):
        self.sing_box = sing_box
        self.concurrency = concurrency
        self.timeout = timeout
        self.batch = batch
        self.workdir = ROOT / ".work" / "singbox"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self.egress = self._egress_from_env()
        if self.egress:
            # shared egress proxies throttle hard under parallelism;
            # measured locally: 37% alive @20 vs 72% @4 on the same pool
            self.concurrency = min(self.concurrency, 6)
        self.detour_mode = ("via local HTTP egress-proxy detour "
                            "(sandbox restriction; UDP protocols tested "
                            "direct and may fail locally)"
                            if self.egress else "direct")

    @staticmethod
    def _egress_from_env():
        raw = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") \
            or os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY")
        if not raw:
            return None
        u = urllib.parse.urlparse(raw)
        if u.scheme not in ("http", "https") or not u.hostname:
            return None
        ob = {"type": "http", "tag": "egress-detour", "server": u.hostname,
              "server_port": u.port or 3128}
        if u.username:
            ob["username"] = urllib.parse.unquote(u.username)
        if u.password:
            ob["password"] = urllib.parse.unquote(u.password)
        return ob

    def _run_batch(self, cfgs: list[Config], fn) -> dict:
        """Start one sing-box with one SOCKS inbound per config, run fn(cfg, port)
        concurrently. Recursively bisects if sing-box rejects the batch config
        so one bad outbound cannot poison the rest."""
        if not cfgs:
            return {}
        ports = free_port_block(len(cfgs))
        inbounds, outbounds, rules = [], [], []
        for i, (cfg, port) in enumerate(zip(cfgs, ports)):
            inbounds.append({"type": "socks", "tag": f"in-{i}",
                             "listen": "127.0.0.1", "listen_port": port})
            ob = outbound(cfg, f"out-{i}")
            if self.egress and cfg.protocol not in ("hysteria2", "tuic"):
                ob["detour"] = "egress-detour"
            outbounds.append(ob)
            rules.append({"inbound": [f"in-{i}"], "outbound": f"out-{i}"})
        if self.egress:
            outbounds.append(self.egress)
        outbounds.append({"type": "block", "tag": "block"})
        conf = {"log": {"level": "error"}, "inbounds": inbounds,
                "outbounds": outbounds,
                "route": {"rules": rules, "final": "block"}}
        self._seq += 1
        path = self.workdir / f"batch-{os.getpid()}-{self._seq}.json"
        path.write_text(json.dumps(conf))
        check = subprocess.run([self.sing_box, "check", "-c", str(path)],
                               capture_output=True, text=True, timeout=30)
        if check.returncode != 0:
            path.unlink(missing_ok=True)
            if len(cfgs) == 1:
                return {cfgs[0].cid: (False, 0.0, "config_rejected_by_sing_box")}
            mid = len(cfgs) // 2
            out = self._run_batch(cfgs[:mid], fn)
            out.update(self._run_batch(cfgs[mid:], fn))
            return out
        proc = subprocess.Popen([self.sing_box, "run", "-c", str(path)],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 5
            ready = set()
            while time.time() < deadline and len(ready) < len(ports):
                for port in ports:
                    if port in ready:
                        continue
                    try:
                        with socket.create_connection(("127.0.0.1", port), 0.3):
                            ready.add(port)
                    except OSError:
                        pass
                if len(ready) < len(ports):
                    time.sleep(0.1)
            results = {}
            with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
                futs = {ex.submit(fn, cfg, port): cfg
                        for cfg, port in zip(cfgs, ports)}
                for fut in as_completed(futs):
                    cfg = futs[fut]
                    try:
                        results[cfg.cid] = fut.result()
                    except Exception as e:
                        results[cfg.cid] = (False, 0.0, f"error:{e}")
            return results
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            path.unlink(missing_ok=True)

    def test_round(self, cfgs: list[Config], round_no: int):
        def probe(cfg, port):
            ok, ms, body, _sz = curl_through(port, TEST_URL, self.timeout)
            loc, ip = "XX", ""
            if ok:
                for line in body.splitlines():
                    if line.startswith("loc="):
                        loc = line[4:].strip() or "XX"
                    elif line.startswith("ip="):
                        ip = line[3:].strip()
                if loc == "XX":
                    ok = False
            return ok, ms, (loc, ip)
        done = 0
        for i in range(0, len(cfgs), self.batch):
            chunk = cfgs[i:i + self.batch]
            results = self._run_batch(chunk, probe)
            for cfg in chunk:
                ok, ms, extra = results.get(cfg.cid, (False, 0.0, ("XX", "")))
                cfg.rounds_tried += 1
                if ok:
                    cfg.rounds_ok += 1
                    cfg.latencies_ms.append(ms)
                    loc, ip = extra if isinstance(extra, tuple) else ("XX", "")
                    if loc != "XX":
                        cfg.exit_country = loc
                    if ip:
                        cfg.exit_ip = ip
            done += len(chunk)
            alive = sum(1 for c in cfgs if c.rounds_ok > 0)
            print(f"  round {round_no}: {done}/{len(cfgs)} probed, "
                  f"{alive} alive so far", flush=True)

    def speed_test(self, cfgs: list[Config]):
        def probe(cfg, port):
            ok, ms, body, nbytes = curl_through(port, SPEED_URL, self.timeout)
            if ok and ms > 0 and nbytes > 50_000:
                mbps = (nbytes * 8) / (ms / 1000.0) / 1_000_000
                return True, min(mbps, 1000.0), ""
            return False, 0.0, ""
        # lower concurrency for bandwidth fairness
        old = self.concurrency
        self.concurrency = min(old, 4 if self.egress else 8)
        try:
            for i in range(0, len(cfgs), self.batch):
                chunk = cfgs[i:i + self.batch]
                results = self._run_batch(chunk, probe)
                for cfg in chunk:
                    ok, mbps, _ = results.get(cfg.cid, (False, 0.0, ""))
                    cfg.speed_mbps = round(mbps, 2) if ok else 0.0
        finally:
            self.concurrency = old


# --------------------------------------------------------------------------- #
# scoring (documented in README + status.json; keep the three in sync)
# --------------------------------------------------------------------------- #
SCORING_FORMULA = {
    "total": 100,
    "success_rate": "40 * rounds_ok / rounds_tried",
    "latency": "25 * clamp01(1 - (median_ms - 100) / 2400)  # 100ms->25, 2500ms->0",
    "speed": "15 * clamp01(mbps / 20)  # only for speed-tested top candidates, else 0",
    "security": "10 reality / 9 hysteria2+tuic / 8 vless+trojan TLS / "
                "7 vmess TLS or shadowsocks / 1 plaintext",
    "stability": "5 * clamp01(1 - stdev_ms / median_ms)",
    "source_trust": "5 * clamp01((source_weight + min(extra_sources,2)) / 7)",
}


def final_score(cfg: Config) -> float:
    if cfg.rounds_tried == 0 or cfg.rounds_ok == 0:
        cfg.score = 0.0
        return 0.0
    s = 40.0 * cfg.rounds_ok / cfg.rounds_tried
    med = statistics.median(cfg.latencies_ms) if cfg.latencies_ms else 2500
    s += 25.0 * clamp01(1 - (med - 100) / 2400)
    if cfg.speed_mbps:
        s += 15.0 * clamp01(cfg.speed_mbps / 20)
    s += security_points(cfg)
    if len(cfg.latencies_ms) >= 2 and med > 0:
        s += 5.0 * clamp01(1 - statistics.pstdev(cfg.latencies_ms) / med)
    elif len(cfg.latencies_ms) == 1:
        s += 2.5
    s += 5.0 * clamp01((cfg.source_weight + min(len(cfg.seen_sources) - 1, 2)) / 7)
    cfg.score = round(s, 1)
    return cfg.score


def median_ms(cfg: Config) -> int:
    return int(statistics.median(cfg.latencies_ms)) if cfg.latencies_ms else 0


def select_final(tested: list[Config], limit: int, country_cap: int,
                 host_cap: int, exit_ip_cap: int) -> list[Config]:
    ranked = sorted([c for c in tested if c.rounds_ok > 0 and
                     c.exit_country != "IR"],
                    key=lambda c: (-c.score, median_ms(c), c.cid))
    chosen, cc, host, eip = [], collections.Counter(), collections.Counter(), \
        collections.Counter()
    in_chosen = set()
    for relax in (1, 2, 100):
        for cfg in ranked:
            if len(chosen) >= limit:
                return chosen
            if id(cfg) in in_chosen:
                continue
            if cc[cfg.exit_country] >= country_cap * relax:
                continue
            if host[cfg.host] >= host_cap * relax:
                continue
            if cfg.exit_ip and eip[cfg.exit_ip] >= exit_ip_cap * relax:
                continue
            chosen.append(cfg)
            in_chosen.add(id(cfg))
            cc[cfg.exit_country] += 1
            host[cfg.host] += 1
            if cfg.exit_ip:
                eip[cfg.exit_ip] += 1
    return chosen


# --------------------------------------------------------------------------- #
# output writing (Hiddify-compatible subscription format)
# --------------------------------------------------------------------------- #
def renamed_uri(cfg: Config, rank: int) -> str:
    cc = cfg.exit_country or "XX"
    label = (f"{flag_emoji(cc)} SAVAGE-{rank:03d} | {cc} | "
             f"{cfg.protocol.upper()} | {cfg.score:.0f} | {median_ms(cfg)}ms")
    if cfg.protocol == "vmess":
        data = dict(cfg.fields.get("vmess_json") or {})
        data["ps"] = label
        payload = base64.b64encode(
            json.dumps(data, ensure_ascii=False).encode()).decode()
        return f"vmess://{payload}"
    base = cfg.raw.split("#")[0]
    return f"{base}#{urllib.parse.quote(label)}"


def sub_headers(title: str, interval_h: int = 3) -> list[str]:
    return [
        f"#profile-title: {title}",
        f"#profile-update-interval: {interval_h}",
        "#profile-web-page-url: https://github.com/w1ripero/savage-vpn",
        "#support-url: https://github.com/w1ripero/savage-vpn/issues",
        "#profile-description: Tested from the collector location (see status.json), "
        "NOT verified from inside Iran. Free public proxies: unknown operators, "
        "do not use for banking or sensitive accounts.",
    ]


def write_sub(path: Path, title: str, cfgs: list[Config]):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = sub_headers(title)
    lines += [renamed_uri(c, i + 1) for i, c in enumerate(cfgs)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def detect_test_location() -> dict:
    """Where are WE testing from? Direct (no proxy) Cloudflare trace."""
    loc, colo = "XX", ""
    try:
        text = fetch_text(TEST_URL, timeout=15)
        for line in text.splitlines():
            if line.startswith("loc="):
                loc = line[4:].strip() or "XX"
            elif line.startswith("colo="):
                colo = line[5:].strip()
    except Exception:
        pass
    return {"egress_country": loc, "cloudflare_colo": colo,
            "tested_from_iran": loc == "IR",
            "note": ("Tests were run from the collector machine above, not "
                     "from inside Iran (unless egress_country == IR). "
                     "Iranian ISP filtering is NOT verified by this run.")}


def ensure_sing_box(explicit: str | None, install: bool) -> str | None:
    candidates = [explicit, shutil.which("sing-box"),
                  str(ROOT / ".work" / "bin" / "sing-box")]
    # local dev layout from manual download
    for p in (ROOT / ".work").glob("sing-box-*/sing-box"):
        candidates.append(str(p))
    for c in candidates:
        if c and Path(c).exists() and os.access(c, os.X_OK):
            return c
    if not install:
        return None
    import platform
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch or sys.platform != "linux":
        print("! sing-box auto-install only supports linux amd64/arm64")
        return None
    url = (f"https://github.com/SagerNet/sing-box/releases/download/"
           f"v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-{arch}.tar.gz")
    dest_dir = ROOT / ".work" / "bin"
    dest_dir.mkdir(parents=True, exist_ok=True)
    tar_path = dest_dir / "sing-box.tar.gz"
    print(f"Downloading sing-box {SING_BOX_VERSION} from official GitHub release...")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read()
    if arch == "amd64":
        digest = hashlib.sha256(data).hexdigest()
        if digest != SING_BOX_SHA256_AMD64:
            print(f"! sing-box sha256 mismatch: {digest} != pinned; refusing")
            return None
    tar_path.write_bytes(data)
    with tarfile.open(tar_path) as tf:
        member = [m for m in tf.getmembers() if m.name.endswith("/sing-box")][0]
        extracted = tf.extractfile(member).read()
    binary = dest_dir / "sing-box"
    binary.write_bytes(extracted)
    binary.chmod(0o755)
    tar_path.unlink(missing_ok=True)
    return str(binary)


def sing_box_version(path: str) -> str:
    try:
        r = subprocess.run([path, "version"], capture_output=True, text=True,
                           timeout=15)
        return r.stdout.splitlines()[0].strip() if r.stdout else "unknown"
    except Exception:
        return "unknown"


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SAVAGE VPN collector")
    ap.add_argument("--sources", default=str(ROOT / "sources.yaml"))
    ap.add_argument("--test-limit", type=int, default=700)
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=8,
                    help="per-request timeout seconds (HTTPS through proxy)")
    ap.add_argument("--speed-top", type=int, default=80)
    ap.add_argument("--sub-limit", type=int, default=300)
    ap.add_argument("--best-limit", type=int, default=50)
    ap.add_argument("--country-cap", type=int, default=45,
                    help="max configs per exit country in sub.txt")
    ap.add_argument("--sing-box", default=None)
    ap.add_argument("--install-sing-box", action="store_true")
    ap.add_argument("--no-test", action="store_true",
                    help="parse only; outputs are UNVERIFIED pre-score picks")
    args = ap.parse_args(argv)

    started = datetime.now(timezone.utc)
    print(f"SAVAGE VPN collector {started.isoformat()}")
    sources = parse_sources_yaml(Path(args.sources))
    print(f"{len(sources)} sources enabled")
    configs, stats = collect(sources)
    print(f"unique valid configs: {len(configs)} "
          f"(raw {stats['raw_uris']}, rejects {dict(stats['reject_reasons'].most_common(8))})")
    if not configs:
        print("ERROR: no valid configs collected; keeping previous outputs")
        return 1

    pool = select_test_pool(configs, args.test_limit)
    print(f"test pool: {len(pool)} "
          f"{dict(collections.Counter(c.protocol for c in pool))}")

    location = detect_test_location()
    print(f"test location egress: {location['egress_country']} "
          f"(colo {location['cloudflare_colo']}), from Iran: {location['tested_from_iran']}")

    tested = False
    sb_version = "not used"
    detour_mode = "not tested"
    if args.no_test:
        print("WARNING: --no-test, outputs UNVERIFIED")
        for c in pool:
            c.score = round(pre_score(c), 1)
            c.exit_country = "XX"
        survivors = pool
    else:
        sb = ensure_sing_box(args.sing_box, args.install_sing_box)
        if not sb:
            print("ERROR: sing-box not found. Install it or pass "
                  "--install-sing-box / --sing-box PATH. "
                  "Refusing to publish untested configs as tested.")
            return 2
        sb_version = sing_box_version(sb)
        print(f"using {sb_version} at {sb}")
        tester = Tester(sb, concurrency=args.concurrency, timeout=args.timeout)
        detour_mode = tester.detour_mode
        print(f"dial mode: {detour_mode}")
        alive = pool
        for rnd in range(1, args.rounds + 1):
            print(f"round {rnd}/{args.rounds}: probing {len(alive)} configs "
                  f"(HTTPS via proxy, timeout {args.timeout}s, "
                  f"concurrency {args.concurrency})")
            tester.test_round(alive, rnd)
            # keep round-1 survivors for all rounds so 2/3 is possible
            alive = [c for c in pool if c.rounds_ok > 0]
            print(f"  survivors after round {rnd}: {len(alive)}")
            if not alive:
                break
        tested = True
        for c in pool:
            final_score(c)
        # speed-test the current top candidates, then rescore
        top = sorted(alive, key=lambda c: -c.score)[:args.speed_top]
        if top:
            print(f"speed-testing top {len(top)} (1MB via proxy)...")
            tester.speed_test(top)
            for c in pool:
                final_score(c)
        survivors = alive

    # final selection: prefer >=2 successful rounds; fill with 1-round only
    # if that leaves a very small list, and say so in status.json.
    strong = [c for c in survivors if c.rounds_ok >= 2] if tested else survivors
    fill_note = ""
    sub = select_final(strong, args.sub_limit, args.country_cap,
                       host_cap=2, exit_ip_cap=3)
    if tested and len(sub) < 100:
        extra_pool = [c for c in survivors if c.rounds_ok == 1]
        extra = select_final(extra_pool, 100 - len(sub), args.country_cap,
                             host_cap=2, exit_ip_cap=3)
        sub_obj_ids = {id(c) for c in sub}
        extra = [c for c in extra if id(c) not in sub_obj_ids]
        if extra:
            fill_note = (f"sub.txt includes {len(extra)} configs that passed "
                         f"only 1/{args.rounds} rounds because fewer than 100 "
                         f"configs passed >=2 rounds")
            sub = sorted(sub + extra, key=lambda c: -c.score)
    best = select_final(sub, args.best_limit, country_cap=12,
                        host_cap=1, exit_ip_cap=2)
    # best must be a subset of sub in score order; select_final caps may skip
    # some top entries for diversity -- that is intentional.
    print(f"sub: {len(sub)}  best: {len(best)}  {fill_note}")
    print("sub countries:", dict(collections.Counter(c.exit_country for c in sub).most_common()))
    print("sub protocols:", dict(collections.Counter(c.protocol for c in sub)))

    if tested and len(sub) < 10:
        print("ERROR: fewer than 10 configs survived testing; "
              "keeping previous outputs instead of publishing a broken list")
        return 3

    # ---- write outputs -------------------------------------------------- #
    write_sub(ROOT / "sub.txt", "SAVAGE VPN", sub)
    write_sub(ROOT / "best.txt", "SAVAGE VPN | BEST", best)

    countries_dir = ROOT / "countries"
    countries_dir.mkdir(exist_ok=True)
    for old in countries_dir.glob("*.txt"):
        old.unlink()
    by_country = collections.defaultdict(list)
    for c in sub:
        by_country[c.exit_country].append(c)
    for cc, lst in sorted(by_country.items()):
        write_sub(countries_dir / f"{cc}.txt", f"SAVAGE VPN | {cc}", lst)

    proto_dir = ROOT / "protocols"
    proto_dir.mkdir(exist_ok=True)
    for old in proto_dir.glob("*.txt"):
        old.unlink()
    by_proto = collections.defaultdict(list)
    for c in sub:
        by_proto[c.protocol].append(c)
    for proto in PROTOCOLS:
        if by_proto.get(proto):
            write_sub(proto_dir / f"{proto}.txt",
                      f"SAVAGE VPN | {proto.upper()}", by_proto[proto])

    # results.csv: full audit trail of the test pool (no credentials)
    with open(ROOT / "results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["config_id", "protocol", "host", "port", "security",
                    "transport", "source", "exit_country", "rounds_ok",
                    "rounds_tried", "median_ms", "speed_mbps", "score",
                    "in_sub", "in_best"])
        sub_ids, best_ids = {c.cid for c in sub}, {c.cid for c in best}
        for c in sorted(pool, key=lambda x: -x.score):
            w.writerow([c.cid, c.protocol, c.host, c.port, c.security,
                        c.transport, c.source, c.exit_country, c.rounds_ok,
                        c.rounds_tried, median_ms(c),
                        c.speed_mbps if c.speed_mbps is not None else "",
                        c.score, c.cid in sub_ids, c.cid in best_ids])

    # feedback.csv: preserve any user-filled rows, refresh the template rows
    feedback_path = ROOT / "feedback.csv"
    preserved = {}
    if feedback_path.exists():
        try:
            with open(feedback_path, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    if (row.get("works_in_iran") or "").strip():
                        preserved[row["config_id"]] = row
        except Exception:
            preserved = {}
    with open(feedback_path, "w", newline="", encoding="utf-8") as fh:
        fields = ["config_id", "name", "country", "protocol", "works_in_iran",
                  "isp", "city", "speed_mbps", "notes", "date"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        seen_ids = set()
        for i, c in enumerate(best):
            row = preserved.get(c.cid, {})
            w.writerow({
                "config_id": c.cid,
                "name": f"SAVAGE-{i+1:03d}",
                "country": c.exit_country, "protocol": c.protocol,
                "works_in_iran": row.get("works_in_iran", ""),
                "isp": row.get("isp", ""), "city": row.get("city", ""),
                "speed_mbps": row.get("speed_mbps", ""),
                "notes": row.get("notes", ""), "date": row.get("date", ""),
            })
            seen_ids.add(c.cid)
        for cid, row in preserved.items():
            if cid not in seen_ids:
                w.writerow({k: row.get(k, "") for k in fields})

    finished = datetime.now(timezone.utc)
    status = {
        "generated_at_utc": finished.isoformat(),
        "generated_at_tehran": finished.astimezone(
            __import__("zoneinfo").ZoneInfo("Asia/Tehran")).isoformat(),
        "duration_seconds": round((finished - started).total_seconds()),
        "tested": tested,
        "test_method": ("sing-box local SOCKS inbound per config, HTTPS GET "
                        f"{TEST_URL} through the proxy, "
                        f"{args.rounds} rounds, timeout {args.timeout}s, "
                        f"concurrency {args.concurrency}; speed: 1MB from "
                        "speed.cloudflare.com for top candidates"),
        "sing_box": sb_version,
        "dial_mode": detour_mode,
        "test_location": location,
        "iran_verified": location["tested_from_iran"],
        "warning_fa": "این تست‌ها از داخل ایران انجام نشده‌اند (مگر اینکه "
                      "egress_country برابر IR باشد)؛ کارکردن روی اینترنت "
                      "ایران تأیید نشده و نیازمند بازخورد کاربر است.",
        "counts": {
            "sources_enabled": len(sources),
            "raw_uris": stats["raw_uris"],
            "parsed_ok_before_dedupe": stats["parsed_ok"],
            "unique_valid": len(configs),
            "test_pool": len(pool),
            "survived_at_least_1_round": len([c for c in pool if c.rounds_ok >= 1]),
            "survived_at_least_2_rounds": len([c for c in pool if c.rounds_ok >= 2]),
            "survived_all_rounds": len([c for c in pool
                                        if c.rounds_tried and c.rounds_ok == c.rounds_tried]),
            "sub_txt": len(sub),
            "best_txt": len(best),
        },
        "sub_countries": dict(collections.Counter(c.exit_country for c in sub).most_common()),
        "best_countries": dict(collections.Counter(c.exit_country for c in best).most_common()),
        "sub_protocols": dict(collections.Counter(c.protocol for c in sub)),
        "reject_reasons": dict(stats["reject_reasons"].most_common()),
        "sources": stats["sources"],
        "scoring_formula": SCORING_FORMULA,
        "limits": {"sub_max": args.sub_limit, "best_max": args.best_limit,
                   "country_cap_sub": args.country_cap,
                   "country_cap_best": 12},
        "fill_note": fill_note,
        "best_top10": [{"rank": i + 1, "config_id": c.cid,
                        "country": c.exit_country, "protocol": c.protocol,
                        "score": c.score, "median_ms": median_ms(c),
                        "speed_mbps": c.speed_mbps,
                        "rounds": f"{c.rounds_ok}/{c.rounds_tried}"}
                       for i, c in enumerate(best[:10])],
    }
    (ROOT / "status.json").write_text(
        json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"done in {status['duration_seconds']}s -> sub.txt {len(sub)}, "
          f"best.txt {len(best)}, countries {sorted(by_country)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
