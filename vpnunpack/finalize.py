"""استخراج الإعداد النهائي الجاهز للاستخدام من نتيجة الفك.

بعض التطبيقات (زي Dark Tunnel / NetMod / HTTP Custom) بتفك الملف لطبقة
JSON جوّاها الإعداد الحقيقي مدفون: address / port / password / path / host.
الوحدة دي بتطلّعه من جوه أي طبقة، بتنضّفه، وتبني:
  • إعداد Xray كامل جاهز للتشغيل
  • روابط مشاركة جاهزة (trojan:// / vless:// / vmess:// / ss://)
"""
from __future__ import annotations

import json
import re
from typing import Any

import base64
import hashlib

# هوستات بتتحط كتمويه ومش سيرفر حقيقي
PLACEHOLDER_HOSTS = {
    "google.com",
    "www.google.com",
    "youtube.com",
    "bing.com",
    "example.com",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "1.1.1.1",
    "8.8.8.8",
    "cloudflare.com",
    "speedtest.net",
    "microsoft.com",
}

_VAR_RE_QUOTED = re.compile(r'"\$([A-Z0-9_]+)"')
_VAR_RE_BARE = re.compile(r"\$([A-Z0-9_]+)")


# ------------------------------------------------------------------ أدوات
def decode_hex_field(value: str) -> str | None:
    """يفكّ قيم زي `hex:6237…` اللي التطبيقات بتحفظ بيها نص/باسورد.

    بيرجّع النص المفكوك، أو None لو مش قابل للفك.
    """
    if not isinstance(value, str) or not value.lower().startswith("hex:"):
        return None
    raw_hex = value[4:].strip()
    if len(raw_hex) % 2:
        return None
    try:
        blob = bytes.fromhex(raw_hex)
    except ValueError:
        return None
    empty_hash = hashlib.sha256(b"").hexdigest()
    # صيغة checksum فاضية: ascii(sha256("")) + sha256("")  →  معناها الحقل فاضي
    if (
        len(blob) == 96
        and blob[:64].decode("ascii", "ignore") == empty_hash
        and blob[64:].hex() == empty_hash
    ):
        return ""
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if all(31 < ord(c) or c in "\n\r\t" for c in text):
        return text.strip()
    return None


def _var_value(name: str) -> Any:
    upper = name.upper()
    if upper.endswith("ENABLED") or upper.endswith("ENABLE"):
        return True
    if upper.endswith("PORT"):
        return 10808
    if upper.endswith("HOST"):
        return "127.0.0.1"
    if upper.endswith("PATH"):
        return "/"
    return ""


def loads_lenient(text: str) -> Any:
    """JSON فيه متغيّرات زي $SOCKS5_LISTEN_PORT (مش JSON صارم)."""
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    text = _VAR_RE_QUOTED.sub(lambda m: json.dumps(_var_value(m.group(1))), text)
    text = _VAR_RE_BARE.sub(lambda m: json.dumps(_var_value(m.group(1))), text)
    return json.loads(text)


def iter_strings(obj: Any):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def find_v2ray_config(obj: Any) -> dict[str, Any] | None:
    """يدوّر على أي نص JSON جوّه النتيجة فيه outbounds."""
    best = None
    for text in iter_strings(obj):
        stripped = text.strip()
        if not stripped.startswith("{") or "outbounds" not in stripped:
            continue
        try:
            parsed = loads_lenient(stripped)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(parsed, dict) and parsed.get("outbounds"):
            # نفضّل اللي فيه outbound مش socks/http
            score = 1 if _real_outbound(parsed) else 0
            if best is None or score > best[0]:
                best = (score, parsed)
    return best[1] if best else None


def _real_outbound(config: dict[str, Any]) -> dict[str, Any] | None:
    for out in config.get("outbounds") or []:
        if not isinstance(out, dict):
            continue
        protocol = str(out.get("protocol") or "").lower()
        if protocol in ("socks", "http", "freedom", "blackhole", "dns"):
            continue
        return out
    return None


def _deep_get(data: Any, *keys: str) -> Any:
    for key in keys:
        if isinstance(data, dict):
            data = data.get(key)
        else:
            return None
    return data


# ------------------------------------------------------- تحليل الـ outbound
def parse_outbound(out: dict[str, Any]) -> dict[str, Any]:
    protocol = str(out.get("protocol") or "").lower()
    settings = out.get("settings") or {}
    stream = out.get("streamSettings") or {}

    server = {}
    if isinstance(settings.get("servers"), list) and settings["servers"]:
        server = settings["servers"][0] or {}
    elif isinstance(settings.get("vnext"), list) and settings["vnext"]:
        server = settings["vnext"][0] or {}
    elif isinstance(settings.get("server"), str):
        server = settings

    network = str(stream.get("network") or "tcp")
    security = str(stream.get("security") or "none")
    tls = stream.get("tlsSettings") or {}
    ws = stream.get("wsSettings") or {}
    grpc = stream.get("grpcSettings") or {}
    headers = {str(k).lower(): v for k, v in (ws.get("headers") or {}).items()}

    address = str(server.get("address") or server.get("host") or "")
    port = server.get("port") or 443
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 443

    conf: dict[str, Any] = {
        "protocol": protocol,
        "address": address,
        "port": port,
        "network": network,
        "security": security,
        "sni": str(tls.get("serverName") or ""),
        "allow_insecure": bool(tls.get("allowInsecure")),
        "path": str(ws.get("path") or grpc.get("serviceName") or ""),
        "host_header": str(headers.get("host") or ""),
    }

    if protocol in ("trojan",):
        conf["password"] = str(server.get("password") or "")
    elif protocol in ("vless", "vmess"):
        conf["uuid"] = str(server.get("id") or server.get("uuid") or "")
        conf["flow"] = str(server.get("flow") or "")
    conf["mux"] = bool(_deep_get(out, "mux", "enabled"))
    return conf


# --------------------------------------------------------------- روابط
def _q(value: str) -> str:
    from urllib.parse import quote

    return quote(str(value), safe="")


def build_links(conf: dict[str, Any], label: str = "") -> list[str]:
    import base64 as b64

    proto = conf.get("protocol")
    net = conf.get("network") or "tcp"
    sec = conf.get("security") or "none"
    params: list[str] = []
    if net and net != "tcp":
        params.append(f"type={net}")
    if sec and sec != "none":
        params.append(f"security={sec}")
    if conf.get("sni"):
        params.append(f"sni={_q(conf['sni'])}")
    if conf.get("host_header"):
        params.append(f"host={_q(conf['host_header'])}")
    if conf.get("path"):
        params.append(f"path={_q(conf['path'])}")
    if conf.get("allow_insecure"):
        params.append("allowInsecure=1")
    alias = _q(label or conf.get("name") or "config")
    host = conf.get("address") or ""
    port = conf.get("port")

    if proto == "trojan":
        query = "&".join(params)
        return [
            f"trojan://{_q(conf.get('password', ''))}@{host}:{port}"
            + (f"?{query}" if query else "")
            + f"#{alias}"
        ]
    if proto == "vless":
        params.insert(0, f"encryption=none")
        if conf.get("flow"):
            params.append(f"flow={_q(conf['flow'])}")
        query = "&".join(params)
        return [
            f"vless://{conf.get('uuid', '')}@{host}:{port}"
            + (f"?{query}" if query else "")
            + f"#{alias}"
        ]
    if proto == "vmess":
        payload = {
            "v": "2",
            "ps": label or "config",
            "add": host,
            "port": str(port),
            "id": conf.get("uuid", ""),
            "aid": "0",
            "net": net,
            "type": "none",
            "host": conf.get("host_header", ""),
            "path": conf.get("path", ""),
            "tls": "" if sec == "none" else sec,
            "sni": conf.get("sni", ""),
        }
        blob = b64.b64encode(json.dumps(payload, ensure_ascii=False).encode()).decode()
        return [f"vmess://{blob}"]
    return []


# ------------------------------------------------------- إعداد Xray نضيف
def clean_xray_config(conf: dict[str, Any]) -> dict[str, Any]:
    outbound: dict[str, Any] = {
        "tag": "proxy",
        "protocol": conf.get("protocol"),
        "settings": {},
        "streamSettings": {},
    }
    proto = conf.get("protocol")
    if proto == "trojan":
        outbound["settings"] = {
            "servers": [
                {
                    "address": conf.get("address"),
                    "port": conf.get("port"),
                    "password": conf.get("password", ""),
                }
            ]
        }
    elif proto == "vless":
        server = {
            "address": conf.get("address"),
            "port": conf.get("port"),
            "id": conf.get("uuid", ""),
        }
        if conf.get("flow"):
            server["flow"] = conf["flow"]
        outbound["settings"] = {"vnext": [server]}
    elif proto == "vmess":
        outbound["settings"] = {
            "vnext": [
                {
                    "address": conf.get("address"),
                    "port": conf.get("port"),
                    "users": [{"id": conf.get("uuid", ""), "alterId": 0, "security": "auto"}],
                }
            ]
        }

    stream: dict[str, Any] = {"network": conf.get("network") or "tcp"}
    if conf.get("security") in ("tls", "xtls"):
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": conf.get("sni") or conf.get("host_header") or conf.get("address"),
            "allowInsecure": bool(conf.get("allow_insecure")),
        }
    if conf.get("network") == "ws":
        stream["wsSettings"] = {
            "path": conf.get("path") or "/",
            "headers": {"Host": conf.get("host_header") or conf.get("address")},
        }
    outbound["streamSettings"] = stream
    if conf.get("mux"):
        outbound["mux"] = {"enabled": True, "concurrency": 8}

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "outboundTag": "direct", "domain": ["geosite:private"]}],
        },
    }


# ------------------------------------------------------------- نقطة الدخول
def finalize(result: dict[str, Any]) -> dict[str, Any]:
    """يرجّع {'configs': [...], 'links': [...], 'notes': [...], 'xray': {...}}"""
    out: dict[str, Any] = {"configs": [], "links": [], "notes": [], "xray": None}
    if not isinstance(result, dict):
        return out

    v2ray = find_v2ray_config(result)
    if not v2ray:
        return out

    raw = _real_outbound(v2ray)
    if not raw:
        return out

    conf = parse_outbound(raw)
    out["configs"].append(conf)

    # لو العنوان تمويه والـ Host header فيه السيرفر الحقيقي → نسخة بديلة
    host_header = conf.get("host_header", "")
    if (
        host_header
        and host_header.lower() != conf["address"].lower()
        and conf["address"].lower() in PLACEHOLDER_HOSTS
    ):
        out["notes"].append(
            f"العنوان المكتوب {conf['address']} تمويه؛ الـ Host الحقيقي هو {host_header} — "
            "الرابط تحت بيستخدم السيرفر الحقيقي، ونسخة تانية بالعنوان الأصلي في ملف JSON."
        )
        alt = dict(conf)
        alt["address"] = host_header
        alt["note"] = "address = ws Host (المحتمل الأصح)"
        out["configs"].insert(0, alt)
        conf["note"] = "address كما هو في الملف الأصلي"

    name = str(_deep_get(result, "config", "name") or "config")
    for item in out["configs"]:
        out["links"].extend(build_links(item, name))

    out["xray"] = clean_xray_config(out["configs"][0])

    # ملاحظات على الحقول المقفولة/الفاضية
    locked = _deep_get(result, "decryptedLockedConfig", "DecryptedInnerConfig", "SshConfig")
    if isinstance(locked, dict) and locked.get("IsLocked") and not locked.get("Host"):
        if str(conf.get("protocol")) != "ssh":
            out["notes"].append("طبقة SSH مقفولة وفاضية — مش محتاجة أصلاً، النفق شغّال بـ TROJAN.")

    app_pwd = _deep_get(result, "decryptedLockedConfig", "LockedAppConfig", "Password")
    if isinstance(app_pwd, str) and app_pwd.lower().startswith("hex:"):
        decoded = decode_hex_field(app_pwd)
        if decoded == "":
            out["notes"].append("حقل Password في إعداد التطبيق فاضي/مقفول (مش باسورد النفق).")

    return out
