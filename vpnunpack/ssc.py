"""SSH Custom ‏(.ssc) — فك الطبقات الثلاث."""
from __future__ import annotations

import json
import re
from typing import Any

from .crypto_utils import chacha20_legacy_xor, poly1305_mac

FIXED_NONCE = bytes.fromhex("74d0f3879f9d47f7")
L1_KEY = bytes.fromhex("c8a6a8ea102d5a0baf8fdb1b39cd615c0d07c1edcbde4e82cfdd309bc4587f6b")
L2_KEY = bytes.fromhex("7f9db48ffde449ad19f9ed44b8b27eee334ab4a85b972dca8ff20e4e8ed44e4e")
L3_KEY = bytes.fromhex("d39394517a48971f6e8555e994bee5bd835e5ab2f85fbd76bbd99800f32b967e")

ENCRYPTED_FIELDS = ("g", "l", "h", "i", "v", "w", "x")
HOST_LIKE = {"l", "h", "i", "v", "w", "x"}
HOST_RE = re.compile(r"([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3})")

KEY_MAP = {
    "a": "CONFIGS", "b": "NOTE", "c": "EXPIRY_DATE", "e": "CONFIG_NAME",
    "f": "PAYLOAD_ENABLED", "g": "PAYLOAD", "h": "PROXY", "i": "PROXY_PORT",
    "j": "TUNNEL_TYPE", "k": "PROXY_ENABLED", "l": "SNI_OR_HOST", "m": "PORT",
    "n": "IS_PREMIUM", "o": "USERNAME", "p": "PASSWORD", "q": "UDPGW_PORT",
    "r": "PROTOCOL", "s": "VERSION", "t": "ENCRYPTION", "u": "COMPRESSION",
    "v": "DNS", "w": "NS_SERVER", "x": "PUBKEY", "y": "IS_DEFAULT",
    "z": "SSH_PORT", "ab": "HWID_LOCK", "ac": "ROOT_LOCK", "ad": "PLAYSTORE_LOCK",
    "ae": "EXPIRY_LOCK", "ag": "PASSWORD_LOCK",
}


class SscError(Exception):
    pass


def _open_aead(blob: bytes, nonce: bytes, key: bytes) -> bytes:
    if len(blob) < 16:
        raise SscError("بيانات قصيرة جدًا")
    ct, tag = blob[:-16], blob[-16:]
    poly_key = chacha20_legacy_xor(bytes(32), key, nonce, counter=0)
    mac_input = (0).to_bytes(8, "little") + ct + len(ct).to_bytes(8, "little")
    if poly1305_mac(poly_key, mac_input) != tag:
        raise SscError("فشل التحقق من الوسم (كلمة سر/بصمة مختلفة؟)")
    return chacha20_legacy_xor(ct, key, nonce, counter=1)


def parse_input(data: bytes) -> bytes:
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise SscError("الملف ليس نصًا صالحًا")
    if not text:
        raise SscError("ملف فارغ")
    if text.startswith("ssc://"):
        text = text[len("ssc://") :][::-1]
    compact = "".join(text.split())
    try:
        return bytes.fromhex(compact)
    except ValueError:
        raise SscError("الملف ليس hex — ليس .ssc")


def _derive_inner_nonce(user_key: str) -> bytes | None:
    if len(user_key) != 32:
        return None
    try:
        prefix, suffix = user_key[:16], user_key[16:32]
        raw = bytes.fromhex(suffix[::-1] + "68" + prefix)
    except ValueError:
        return None
    return raw[:8] if len(raw) >= 8 else None


def _clean(value: str, field: str) -> str:
    marker = "[crlf]"
    idx = value.rfind(marker)
    if idx >= 0:
        return value[: idx + len(marker)]
    if field in HOST_LIKE:
        m = HOST_RE.search(value)
        if m:
            return m.group(1)
        return "".join(c for c in value if c.isalnum() or c in ".-_")
    return value


def _decrypt_field(raw: str, field: str, nonce: bytes) -> str | None:
    if len(raw) <= 16:
        return None
    try:
        ct = bytes.fromhex(raw)
    except ValueError:
        return None
    plain = chacha20_legacy_xor(ct, L3_KEY, nonce, counter=1)
    text = plain.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return _clean(text, field)


def _decrypt_profile(profile: dict[str, Any]) -> None:
    user_key = profile.get("b")
    if not isinstance(user_key, str):
        return
    nonce = _derive_inner_nonce(user_key)
    if not nonce:
        return
    for field in ENCRYPTED_FIELDS:
        value = profile.get(field)
        if isinstance(value, str):
            decoded = _decrypt_field(value, field, nonce)
            if decoded is not None:
                profile[field] = decoded


def _remap(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out[KEY_MAP.get(k, k)] = _remap(v)
        return out
    if isinstance(obj, list):
        return [_remap(v) for v in obj]
    return obj


def decrypt(data: bytes) -> dict[str, Any]:
    ct = parse_input(data)
    plain = _open_aead(ct, FIXED_NONCE, L1_KEY)
    outer = json.loads(plain.decode("utf-8", "ignore"))
    if not isinstance(outer, dict):
        raise SscError("محتوى غير متوقّع")

    target = outer
    nonce_text = outer.get("a")
    nested_ct = outer.get("c")
    if isinstance(nonce_text, str) and len(nonce_text) >= 16 and isinstance(nested_ct, str):
        try:
            nested = json.loads(
                _open_aead(bytes.fromhex(nested_ct), bytes.fromhex(nonce_text[:16]), L2_KEY).decode(
                    "utf-8", "ignore"
                )
            )
            if isinstance(nested, dict):
                target = nested
        except (SscError, ValueError, json.JSONDecodeError):
            target = outer

    configs = target.get("a")
    if isinstance(configs, list):
        for profile in configs:
            if isinstance(profile, dict):
                _decrypt_profile(profile)

    return {"format": "ssc", "protection": "aead-l1", "config": _remap(target)}
