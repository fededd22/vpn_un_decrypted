"""HTTP Injector ‏(.ehi) — فك كامل لطبقات الملف.

ترتيب الطبقات كما هو في التطبيق الأصلي:
  إطار الملف -> AES-256-CBC (ستّة IVs ثابتة) -> تقسيم بالنقطتين ->
  AES-128-CBC -> XXTEA -> (اختياري) قفل Argon2id/XChaCha20-Poly1305 ->
  فك تشفير كل حقل على حدة.
"""
from __future__ import annotations

import json
import struct
from typing import Any

from .crypto_utils import (
    aes_cbc_decrypt_raw,
    b64decode_any,
    b64decode_with_alphabet,
    pkcs7_unpad,
    xxtea_decrypt,
)

# ---------------------------------------------------------------- ثوابت APK
L1_KEY = bytes.fromhex("7e1210f7aab956f7a668bda6e57feddb7f84ad840aef8d27b1b969959be3ab6c")
L2_KEY = bytes.fromhex("b2bc617c32d8b9eb1943a5ffa8051eea")
XXTEA_KEY = b"null=V5kU5+FFrY\x00"
DEFAULT_SALT = "EVZJNI"
MSG_XOR_KEY = b"EHIMSG"
EHI_ALPHABET = "RkLC2QaVMPYgGJW/A4f7qzDb9e+t6Hr0Zp8OlNyjuxKcTw1o5EIimhBn3UvdSFXs"

OUTER_IVS = [
    ("bypass", "221d572349555f1d112133236b1f4a3f"),
    ("bypass", "5543494c53443e3f4a6a4539384e776a"),
    ("bypass", "374c2541575e4d531a3c327b75431e5f"),
    ("locked", "2c5d1147bbad422b3b334d4d235f1a53"),
    ("locked", "522b01433a5e8b2fc7549e1ad368e541"),
    ("locked", "337a1035aaedf3458ca167e92d74b839"),
]

FIELD_AES_KEY = "configAesKey"
FIELD_IDENTIFIER = "configIdentifier"
FIELD_SALT = "configSalt"
FIELD_TIMESTAMP = "configTimestamp"
FIELD_EXPIRY = "configExpiryTimestamp"
FIELD_LOCK_MODES = "lockModes"
FIELD_LOCK_MODES_HASH = "lockModesHash"
FIELD_HWID = "configHwid"
FIELD_OPERATOR = "configLockMobileOperatorId"
FIELD_DATA = "configData"
FIELD_MESSAGE = "configMessage"
EMBEDDED_JSON_FIELDS = ("v2rRawJson", "overwriteServerData")


class EhiError(Exception):
    pass


# ------------------------------------------------------------------ الإطار
def parse_container(data: bytes) -> bytes:
    """يقرأ إطار الملف: طولان نصيّان (BE u16) + فجوتان 8 بايت + طول BE u32."""
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise EhiError("ملف .ehi مقصوص أو تالف")
        chunk = data[pos : pos + n]
        pos += n
        return chunk

    len1 = int.from_bytes(take(2), "big")
    take(len1)
    take(8)
    len2 = int.from_bytes(take(2), "big")
    take(len2)
    payload_len = int.from_bytes(take(4), "big")
    take(8)
    payload = take(payload_len)
    if not payload:
        raise EhiError("لا توجد بيانات مشفّرة داخل الملف")
    return payload


# ---------------------------------------------------------------- الطبقات
def _unpad_lenient(data: bytes) -> bytes:
    """إزالة حشو PKCS7 من آخر بلوك فقط (وإن كان تالفًا نُبقي البيانات)."""
    if len(data) < 16:
        return data
    tail = data[-16:]
    pad = tail[-1]
    if 1 <= pad <= 16 and tail[-pad:] == bytes([pad]) * pad:
        return data[: -pad] if pad <= 16 else data
    return data


def _split_outer(text: str):
    parts = text.split(":")
    if len(parts) < 3:
        return None
    return parts[0], parts[2]


def _try_candidate(payload: bytes, iv_hex: str):
    iv = bytes.fromhex(iv_hex)
    try:
        layer1 = _unpad_lenient(aes_cbc_decrypt_raw(payload, L1_KEY, iv))
        text1 = layer1.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    split = _split_outer(text1)
    if not split:
        return None
    iv_b64, ct_b64 = split
    try:
        inner_iv = b64decode_any(iv_b64)
        inner_ct = b64decode_any(ct_b64)
        if len(inner_iv) != 16 or not inner_ct or len(inner_ct) % 16:
            return None
        layer2 = _unpad_lenient(aes_cbc_decrypt_raw(inner_ct, L2_KEY, inner_iv))
        layer3 = xxtea_decrypt(layer2, XXTEA_KEY)
    except (ValueError, Exception):
        return None
    if not layer3:
        return None
    # الطول الحقيقي مخزّن في آخر 4 بايتات (little-endian)
    if len(layer3) >= 4:
        declared = int.from_bytes(layer3[-4:], "little")
        if 1 <= declared <= len(layer3):
            layer3 = layer3[:declared]
        else:
            layer3 = layer3.rstrip(b"\x00")
    start = layer3.find(b"{")
    if start < 0:
        return None
    try:
        obj = json.loads(layer3[start:].decode("utf-8", "ignore"))
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or not obj:
        return None
    return obj


def _decrypt_locked(config: dict[str, Any]) -> dict[str, Any]:
    """فتح قسم القفل المتقدّم: Argon2id + XChaCha20-Poly1305."""
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    from .crypto_utils import xchacha20poly1305_decrypt

    salt = config.get(FIELD_SALT) or DEFAULT_SALT
    encoded = config.get(FIELD_DATA)
    if not isinstance(encoded, str) or not encoded:
        raise EhiError("قسم القفل لا يحتوي بيانات (configData)")
    xor_data = _xor_layer(encoded, salt)
    if xor_data is None:
        raise EhiError("تعذّر فك طبقة XOR الأولى في القفل")
    raw = b64decode_any(xor_data)
    if len(raw) < 0x32 + 16:
        raise EhiError("بيانات القفل غير صالحة")

    time_cost = int.from_bytes(raw[1:5], "little")
    memory_cost = int.from_bytes(raw[5:9], "little")
    parallelism = raw[9]
    argon_salt = raw[0x0A:0x1A]
    nonce = raw[0x1A:0x32]
    aad = raw[:0x1A]
    ciphertext = raw[0x32:]

    if not (1 <= time_cost <= 8 and 1 <= memory_cost <= 65536 and 1 <= parallelism <= 8):
        raise EhiError("معطيات Argon2 غير منطقية — الملف تالف")

    master = _master_key(config)
    key = Argon2id(
        salt=argon_salt,
        length=32,
        iterations=time_cost,
        lanes=parallelism,
        memory_cost=memory_cost,
    ).derive(master)

    plain = xchacha20poly1305_decrypt(ciphertext, key, nonce, aad)
    obj = json.loads(plain.decode("utf-8", "ignore"))
    if not isinstance(obj, dict):
        raise EhiError("محتوى القفل ليس JSON")
    return obj


# ------------------------------------------------------- فك تشفير الحقول
def _xor_layer(encoded: str, key: str) -> str | None:
    """طبقة الحقول: عكس النص -> حذف '?' -> base64 مخصّص -> hex -> XOR بالمفتاح."""
    if encoded is None:
        return None
    if not encoded.strip():
        return ""
    if not key:
        return None
    reversed_text = encoded[::-1]
    clean = "".join(ch for ch in reversed_text if ch != "?" and not ch.isspace())
    try:
        decoded = b64decode_with_alphabet(clean, EHI_ALPHABET)
    except Exception:
        return None
    try:
        hex_text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(hex_text) % 2:
        hex_text = "0" + hex_text
    try:
        ciphertext = bytes.fromhex(hex_text)
    except ValueError:
        return None
    kb = key.encode()
    plain = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(ciphertext))
    plain = bytes(b for b in plain if b != 0)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _decode_message(encoded: str) -> str:
    try:
        raw = b64decode_any(encoded)
        text = raw.decode("utf-8", "replace")
    except Exception:
        return encoded
    units = []
    for i, ch in enumerate(text):
        code = ord(ch)
        units.append(code ^ MSG_XOR_KEY[i % len(MSG_XOR_KEY)])
    return "".join(chr(u & 0xFFFF) for u in units)


def _extract_embedded_json(raw: str):
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(raw[start : end + 1])
    except json.JSONDecodeError:
        return None


def _clean_fields(config: dict[str, Any], salt: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for field, value in config.items():
        if isinstance(value, str) and value.strip():
            if field == FIELD_MESSAGE:
                out[field] = _decode_message(value)
                continue
            decoded = _xor_layer(value, salt)
            out[field] = decoded if decoded is not None else value
        else:
            out[field] = value
    for field in EMBEDDED_JSON_FIELDS:
        val = out.get(field)
        if isinstance(val, str):
            parsed = _extract_embedded_json(val)
            if parsed is not None:
                out[field] = parsed
    return out


def _master_key(config: dict[str, Any]) -> bytes:
    import hashlib

    def material(value) -> str:
        if value is None:
            return "None"
        if value is True:
            return "True"
        if value is False:
            return "False"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, str):
            return value
        return json.dumps(value, ensure_ascii=False)

    def has_content(value) -> bool:
        if value is None or value is False:
            return False
        if value is True:
            return True
        if isinstance(value, (int, float)):
            return value != 0
        if isinstance(value, str):
            return value != ""
        if isinstance(value, (list, dict)):
            return bool(value)
        return True

    buf = []
    for field in (FIELD_AES_KEY, FIELD_IDENTIFIER, FIELD_SALT):
        if field in config and has_content(config[field]):
            buf.append(material(config[field]))
    for field in (FIELD_TIMESTAMP, FIELD_EXPIRY):
        value = material(config.get(field, "0"))
        if value:
            buf.append(value)
    for field in (FIELD_LOCK_MODES, FIELD_LOCK_MODES_HASH, FIELD_HWID, FIELD_OPERATOR):
        if field in config and has_content(config[field]):
            buf.append(material(config[field]))
    return hashlib.sha256("".join(buf).encode()).digest()


# ------------------------------------------------------------------- الواجهة
def decrypt(data: bytes) -> dict[str, Any]:
    payload = parse_container(data)
    config = None
    mode = None
    for name, iv in OUTER_IVS:
        got = _try_candidate(payload, iv)
        if got is not None:
            config, mode = got, name
            break
    if config is None:
        raise EhiError("تعذّر فك الحاوية — الملف ليس .ehi صالحًا أو نسخة غير مدعومة")

    salt = config.get(FIELD_SALT) or DEFAULT_SALT
    if mode == "locked":
        config = _decrypt_locked(config)
        salt = config.get(FIELD_SALT) or salt

    cleaned = _clean_fields(config, salt if isinstance(salt, str) else DEFAULT_SALT)
    return {"format": "ehi", "protection": mode, "config": cleaned}
