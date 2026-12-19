"""Dark Tunnel ‏(.dark) — فك darktunnel:// وملفات القفل المشفّرة.

الصيغة: JSON (أو base64url) يحتوي encryptedLockedConfig، وهي msgpack
مشفّر بـ AES-CFB، وجوّاه msgpack ثانٍ فيه الحقول المسمّاة Encrypted*.
"""
from __future__ import annotations

import json
import struct
from typing import Any

from .crypto_utils import aes_cfb_decrypt_raw, b64decode_any

OUTER_KEY = b"$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd"
INNER_KEY = b"F)J@NcRfUjXn2r4u7x!A%D*G"
IV = bytes.fromhex("232e39185523184a5723586242200e05")


class DarkError(Exception):
    pass


# --------------------------------------------------------- msgpack مصغّر
class _Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.i = 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise DarkError("msgpack مقصوص")
        chunk = self.d[self.i : self.i + n]
        self.i += n
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def unpack(self) -> Any:
        b = self.byte()
        if b <= 0x7F:
            return b
        if b >= 0xE0:
            return b - 0x100
        if 0x80 <= b <= 0x8F:
            return {self.unpack(): self.unpack() for _ in range(b & 0x0F)}
        if 0x90 <= b <= 0x9F:
            return [self.unpack() for _ in range(b & 0x0F)]
        if 0xA0 <= b <= 0xBF:
            return self.take(b & 0x1F).decode("utf-8", "replace")
        if b == 0xC0:
            return None
        if b == 0xC2:
            return False
        if b == 0xC3:
            return True
        if b == 0xC4:
            return self.take(self.byte())
        if b == 0xC5:
            return self.take(struct.unpack(">H", self.take(2))[0])
        if b == 0xC6:
            return self.take(struct.unpack(">I", self.take(4))[0])
        if b == 0xCA:
            return struct.unpack(">f", self.take(4))[0]
        if b == 0xCB:
            return struct.unpack(">d", self.take(8))[0]
        if b == 0xCC:
            return self.byte()
        if b == 0xCD:
            return struct.unpack(">H", self.take(2))[0]
        if b == 0xCE:
            return struct.unpack(">I", self.take(4))[0]
        if b == 0xCF:
            return struct.unpack(">Q", self.take(8))[0]
        if b == 0xD0:
            return struct.unpack(">b", self.take(1))[0]
        if b == 0xD1:
            return struct.unpack(">h", self.take(2))[0]
        if b == 0xD2:
            return struct.unpack(">i", self.take(4))[0]
        if b == 0xD3:
            return struct.unpack(">q", self.take(8))[0]
        if b == 0xD9:
            return self.take(self.byte()).decode("utf-8", "replace")
        if b == 0xDA:
            return self.take(struct.unpack(">H", self.take(2))[0]).decode("utf-8", "replace")
        if b == 0xDB:
            return self.take(struct.unpack(">I", self.take(4))[0]).decode("utf-8", "replace")
        if b == 0xDC:
            return [self.unpack() for _ in range(struct.unpack(">H", self.take(2))[0])]
        if b == 0xDD:
            return [self.unpack() for _ in range(struct.unpack(">I", self.take(4))[0])]
        if b == 0xDE:
            return {self.unpack(): self.unpack() for _ in range(struct.unpack(">H", self.take(2))[0])}
        if b == 0xDF:
            return {self.unpack(): self.unpack() for _ in range(struct.unpack(">I", self.take(4))[0])}
        if b in (0xC7, 0xC8, 0xC9):
            length = {0xC7: self.byte(), 0xC8: struct.unpack(">H", self.take(2))[0]}.get(
                b, struct.unpack(">I", self.take(4))[0]
            )
            self.byte()  # ext type
            return self.take(length)
        raise DarkError(f"نوع msgpack غير مدعوم: 0x{b:02x}")


def msgpack_unpack(data: bytes) -> Any:
    reader = _Reader(data)
    return reader.unpack()


# ---------------------------------------------------------------- مساعدات
def _bytes_to_value(value: bytes) -> Any:
    if not value:
        return ""
    text = None
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if text is not None:
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                pass
        if all(31 < ord(c) or c in "\n\r\t" for c in text):
            return text
    return "hex:" + value.hex()


def _decrypt_blob(blob: bytes, key: bytes) -> bytes:
    return aes_cfb_decrypt_raw(blob, key, IV)


def _decrypt_inner_fields(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key_text = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
            if key_text.startswith("Encrypted") and isinstance(v, bytes):
                out[key_text[len("Encrypted") :]] = _bytes_to_value(_decrypt_blob(v, INNER_KEY))
            else:
                out[key_text] = _decrypt_inner_fields(v)
        return out
    if isinstance(value, list):
        return [_decrypt_inner_fields(v) for v in value]
    if isinstance(value, bytes):
        return _bytes_to_value(value)
    return value


def _to_camel(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and k:
                rename = {
                    "V2RayConfig": "v2rayConfig",
                    "SshConfig": "sshConfig",
                    "InjectConfig": "injectConfig",
                    "DnsttDnsHost": "dnsttUdpDnsHost",
                    "DnsttDnsPort": "dnsttUdpDnsPort",
                    "DnsttPubkey": "dnsttPublicKey",
                }
                out[rename.get(k, k[0].lower() + k[1:])] = _to_camel(v)
            else:
                out[k] = _to_camel(v)
        return out
    if isinstance(value, list):
        return [_to_camel(v) for v in value]
    return value


def _parse_json_input(text: str) -> dict[str, Any]:
    text = text.strip()
    if "darktunnel://" in text:
        payload = text.split("darktunnel://", 1)[1].split()[0]
        text = b64decode_any(payload).decode("utf-8", "replace")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise DarkError("محتوى Dark Tunnel ليس كائن JSON")
    return data


def decrypt(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise DarkError("الملف ليس نصًا (Dark Tunnel ملفات نصية)")
    config = _parse_json_input(text)

    encrypted = config.pop("encryptedLockedConfig", None)
    if not encrypted:
        if not config:
            raise DarkError("لا يوجد محتوى قابل للفك")
        return {"format": "dark", "protection": "none", "config": _to_camel(config)}

    blob = b64decode_any(encrypted) if isinstance(encrypted, str) else encrypted
    outer = msgpack_unpack(_decrypt_blob(blob, OUTER_KEY))
    if not isinstance(outer, dict):
        raise DarkError("الحاوية الخارجية غير متوقّعة")

    locked_app = outer.get("LockedAppConfig", {})
    inner_blob = outer.get("EncryptedLockedConfig", b"")
    inner = None
    if isinstance(inner_blob, bytes) and inner_blob:
        raw_inner = msgpack_unpack(_decrypt_blob(inner_blob, INNER_KEY))
        inner = _decrypt_inner_fields(raw_inner)

    result = {
        "format": "dark",
        "protection": "locked-config",
        "config": _to_camel(config),
        "decryptedLockedConfig": {
            "LockedAppConfig": _decrypt_inner_fields(locked_app),
            "DecryptedInnerConfig": inner,
        },
    }
    return result
