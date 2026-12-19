"""استخراج عام (universal) — يشتغل على أي صيغة، حتى غير المدعومة.

الفكرة: نفكّ أي طبقة قابلة للفك (base64/hex/zlib/gzip/url) بشكل متكرّر،
نجمع السلاسل المقروءة، ونطلّع منها: روابط البروتوكولات، بيانات SSH،
payload، SNI، وقوائم سيرفرات socks/ip:port.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import urllib.parse
import zlib
from typing import Any

LINK_RE = re.compile(
    r"\b(?:vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|snell|wireguard|wg|socks5?)://"
    r"[A-Za-z0-9@:._\-/?=&%+~#\[\]]{4,}",
    re.I,
)


def _plausible_link(link: str) -> bool:
    body = link.split("://", 1)[1]
    return any(ch in body for ch in ".:@")
SSH_RE = re.compile(r"\b([A-Za-z0-9_.\-]{2,32}):([^\s:@/]{1,64})@([A-Za-z0-9.\-]{4,64}):(\d{2,5})\b")
HOSTPORT_RE = re.compile(r"\b((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")
SNI_RE = re.compile(r"(?:sni|host|server_name)\s*[:=]\s*([A-Za-z0-9.\-]{4,64})", re.I)
PRINTABLE_RE = re.compile(rb"[\x20-\x7e\r\n\t]{8,}")

PAYLOAD_HINTS = ("connect ", "http/1.", "host:", "[crlf]", "[lf]", "get /", "post /", "ssh ")


def _try_b64(blob: bytes) -> bytes | None:
    try:
        text = blob.strip()
        if len(text) < 8:
            return None
        clean = re.sub(rb"\s+", b"", text)
        clean = clean.replace(b"-", b"+").replace(b"_", b"/")
        clean += b"=" * (-len(clean) % 4)
        out = base64.b64decode(clean, validate=True)
        return out if len(out) >= 8 else None
    except (binascii.Error, ValueError):
        return None


def _try_hex(blob: bytes) -> bytes | None:
    try:
        text = re.sub(rb"\s+", b"", blob.strip())
        if len(text) < 16 or len(text) % 2:
            return None
        if not all(c in b"0123456789abcdefABCDEF" for c in text):
            return None
        out = bytes.fromhex(text.decode())
        return out if len(out) >= 8 else None
    except ValueError:
        return None


def _try_compress(blob: bytes) -> bytes | None:
    for fn in (zlib.decompress, gzip.decompress, lambda b: zlib.decompress(b, -15)):
        try:
            out = fn(blob)
            if out:
                return out
        except Exception:
            continue
    return None


def _looks_text(blob: bytes) -> bool:
    if not blob:
        return False
    sample = blob[:512]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / max(1, len(sample)) > 0.85


def deep_decode(data: bytes, depth: int = 0, budget: list | None = None) -> list[bytes]:
    """يرجّع كل النسخ المفكوكة (بحد أقصى للعمق والحجم)."""
    if budget is None:
        budget = [64]
    if depth > 4 or budget[0] <= 0:
        return []
    budget[0] -= 1
    results = [data]
    if not _looks_text(data):
        for fn in (_try_compress, _try_b64):
            sub = fn(data)
            if sub and sub != data:
                results.extend(deep_decode(sub, depth + 1, budget))
    else:
        text = data.strip().decode("utf-8", "replace") if isinstance(data, bytes) else data.strip()
        url_decoded = urllib.parse.unquote(text)
        if url_decoded != text:
            results.extend(deep_decode(url_decoded.encode(), depth + 1, budget))
        for fn in (_try_b64, _try_hex, _try_compress):
            sub = fn(text.encode())
            if sub and sub != text.encode():
                results.extend(deep_decode(sub, depth + 1, budget))
    return results


def _walk_strings(obj: Any, path: str = "", out: list | None = None) -> list[tuple[str, str]]:
    if out is None:
        out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_strings(v, f"{path}.{k}" if path else str(k), out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _walk_strings(v, f"{path}[{i}]", out)
    elif isinstance(obj, str):
        out.append((path, obj))
    return out


def extract(data: bytes, parsed: Any = None) -> dict[str, Any]:
    blobs = deep_decode(data)
    strings: list[tuple[str, str]] = []
    if parsed is not None:
        strings.extend(_walk_strings(parsed))
    for blob in blobs:
        for chunk in PRINTABLE_RE.findall(blob):
            strings.append(("", chunk.decode("utf-8", "replace")))

    links: list[str] = []
    ssh: list[dict[str, Any]] = []
    hosts: list[dict[str, Any]] = []
    snis: list[str] = []
    payloads: list[str] = []
    seen_links, seen_ssh, seen_hosts, seen_sni, seen_payload = set(), set(), set(), set(), set()

    for _, text in strings:
        for m in LINK_RE.findall(text):
            if not _plausible_link(m):
                continue
            if m not in seen_links:
                seen_links.add(m)
                links.append(m)
        for user, pwd, host, port in SSH_RE.findall(text):
            key = (user, host, port)
            if key not in seen_ssh:
                seen_ssh.add(key)
                ssh.append({"host": host, "port": int(port), "user": user, "password": pwd})
        for host, port in HOSTPORT_RE.findall(text):
            key = (host, port)
            if key in seen_hosts:
                continue
            if host.replace(".", "").isdigit() and len(host) < 7:
                continue
            seen_hosts.add(key)
            hosts.append({"host": host, "port": int(port)})
        for sni in SNI_RE.findall(text):
            if sni not in seen_sni:
                seen_sni.add(sni)
                snis.append(sni)
        low = text.lower()
        if any(h in low for h in PAYLOAD_HINTS) and len(text) < 4000 and text not in seen_payload:
            seen_payload.add(text)
            payloads.append(text)

    payloads.sort(key=len, reverse=True)
    return {
        "links": links,
        "ssh": ssh[:40],
        "hosts": hosts[:40],
        "sni": snis[:20],
        "payloads": payloads[:5],
        "ssl": _extract_ip_port_lists(blobs),
    }


def _extract_ip_port_lists(blobs: list[bytes]) -> list[dict[str, Any]]:
    """قوائم socks/ip:port البسيطة (ملفات نصية عادية)."""
    found: list[dict[str, Any]] = []
    seen = set()
    for blob in blobs:
        if not _looks_text(blob):
            continue
        for line in blob.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.fullmatch(
                r"(?:(?P<user>[^:@\s]+):(?P<pwd>[^@\s]+)@)?(?P<host>\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.\-]+):(?P<port>\d{2,5})",
                line,
            )
            if not m:
                continue
            key = line
            if key in seen:
                continue
            seen.add(key)
            found.append(
                {
                    "raw": line,
                    "host": m.group("host"),
                    "port": int(m.group("port")),
                    "user": m.group("user"),
                    "password": m.group("pwd"),
                }
            )
            if len(found) >= 200:
                return found
    return found


def try_json(text: str) -> Any:
    t = text.strip()
    if t[:1] not in ("{", "["):
        return None
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        return None
