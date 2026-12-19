"""HTTP Custom ‏(.hc) — فك الحاوية القديمة (build 810) بالكامل.

الطبقات:
  نص الملف -> XOR بمفتاح الحروف اليونيكود -> hex -> ChaCha20 (مفتاح #5) ->
  JSON خارجي -> 32 خانة مفكوكة بـ ChaCha20 (مفتاح #1) -> كل خانة تُفك بمفتاح #7
  مع nonce مشتق من كلمة السر/بصمة الجهاز/المزوّد/المنطقة.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any

from .crypto_utils import chacha20_legacy_xor

OUTER_XOR_KEY = bytes.fromhex("e382e4b8adc386f09f9293")
STATIC_NONCE = b"\xdb" * 8
AUTH_TAG_BYTES = 16

CHACHA_KEYS = [
    bytes.fromhex("2be4342943c6f91ff58987f41a1aafd179eeb4e053f5cea55b11d6a7db58bd7d"),
    bytes.fromhex("3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372"),
    bytes.fromhex("cea9305c95168b162a335b137c61983b8df54e6375da01136547890f14c5fac3"),
    bytes.fromhex("4beeace0e42bae8f29470cf40cf2dfacd5f4e1f751912bf52e803c8c85792193"),
    bytes.fromhex("f8e5f6ebea90558eb32229da24fd0fb7d813091dafe89bb2954fda33b4c60f63"),
    bytes.fromhex("81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c"),
    bytes.fromhex("45635e6fc70486e2fd10d3c2b4780f02d0b4c5f4aa929fc54f86bb8fa4417944"),
    bytes.fromhex("3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea"),
]

KEY_FILE = CHACHA_KEYS[5]
KEY_SLOTS = CHACHA_KEYS[1]
KEY_FIELDS = CHACHA_KEYS[7]

SLOT_COUNT = 32
TOKEN_NAMES = [
    "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
    "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
    "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
    "unlockUserAndPass2", "unknown14", "blockedByHwid", "cloudconfig",
    "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
    "unknown22", "extraSniffer", "unknown24", "v2rayEnabled", "v2rayConfig",
    "version", "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey",
    "dnsResolver",
]

JKL_KEY_OLD = bytes(
    [0xD5, 0xD4, 0xD3, 0xD2, 0xD1, 0xD0, 0xCF, 0xCE, 0xCD, 0xCC, 0xBD, 0xBC,
     0xBB, 0xBA, 0xB9, 0xB8, 0xB7, 0xB6, 0xB5, 0xB4]
)

BRAILLE_ALPHABET = (
    "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚"
)

NUMERIC_PAIRS = re.compile(r"(-?[0-9]+)\.(-?[0-9]+)")
SSH_CREDENTIALS = re.compile(r"^([A-Za-z0-9_.-]+):([0-9-]+)@(.+):(.+)$")
CREDENTIALS = re.compile(r"^([^:]+):(.+)$")


class HcError(Exception):
    pass


class HcModernNotSupported(HcError):
    pass


# ------------------------------------------------------------------ الطبقة 1
def _stream_decrypt(hex_text: str, key: bytes, nonce: bytes) -> str | None:
    try:
        ciphertext = bytes.fromhex("".join(hex_text.split()))
    except ValueError:
        return None
    if len(ciphertext) < AUTH_TAG_BYTES:
        return None
    body = ciphertext[:-AUTH_TAG_BYTES]
    plain = chacha20_legacy_xor(body, key, nonce, counter=1)
    return plain.decode("utf-8", "replace")


def open_outer(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    mapped = []
    for ch in text:
        code = ord(ch)
        if code > 0xFF:
            raise HcError("الملف يحتوي حروفًا غير متوقّعة — ليس .hc")
        mapped.append(code)
    xored = bytes(b ^ OUTER_XOR_KEY[i % len(OUTER_XOR_KEY)] for i, b in enumerate(mapped))
    if not xored or not all(chr(b) in "0123456789abcdefABCDEF" for b in xored):
        raise HcError("طبقة XOR الأولى لم تُنتج hex — ملف .hc غير مدعوم")
    plain = _stream_decrypt(xored.decode(), KEY_FILE, STATIC_NONCE)
    if plain is None:
        raise HcError("تعذّر فك الحاوية الخارجية")
    try:
        outer = json.loads(plain)
    except json.JSONDecodeError:
        raise HcError("الحاوية الخارجية ليست JSON")
    if not isinstance(outer, dict):
        raise HcError("الحاوية الخارجية ليست كائن JSON")
    return outer


# ------------------------------------------------------------- اسماء الحقول
def _decode_nested_base64(value: str) -> str:
    if not value:
        return value
    padded = value + "=" * (-len(value) % 4)
    try:
        data = bytearray(base64.b64decode(padded, validate=False))
    except Exception:
        return value
    for i in range(len(data)):
        data[i] ^= JKL_KEY_OLD[i % len(JKL_KEY_OLD)]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return value
    try:
        inner = base64.b64decode(text + "=" * (-len(text) % 4), validate=False)
        return inner.decode("utf-8")
    except Exception:
        return value


def _decode_numeric_pairs(value: str) -> str:
    matches = list(NUMERIC_PAIRS.finditer(value))
    iv = len(matches)
    out = bytearray()
    for m in matches:
        try:
            first = int(m.group(1))
            second = int(m.group(2))
        except ValueError:
            continue
        exponent = second - iv
        if not (0 <= exponent <= 127):
            continue
        divisor = 1 << exponent
        byte = ((first - iv) // divisor) % 256
        out.append(byte & 0xFF)
    return out.decode("utf-8", "replace")


HOSTLIKE_VALUE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,})$"
)


def _decode_credential(value: str) -> str:
    # لو القيمة أصلًا هوست/IP صريح نسيبه زي ما هو
    if HOSTLIKE_VALUE.match(value.strip()):
        return value
    decoded = _decode_numeric_pairs(value)
    return decoded if decoded else value


def _decode_braille(value: str) -> str:
    chars = list(value)
    alphabet = list(BRAILLE_ALPHABET)
    out = bytearray()
    for i in range(0, len(chars) - 1, 2):
        try:
            first = alphabet.index(chars[i])
            second = alphabet.index(chars[i + 1])
        except ValueError:
            return value
        out.append((first * 16 + second) & 0xFF)
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return value


def _process_credentials(raw: str, is_ssh: bool) -> str:
    if not raw:
        return raw
    value = raw
    if is_ssh and raw and raw[0] in BRAILLE_ALPHABET:
        value = _decode_braille(raw)
    if is_ssh:
        m = SSH_CREDENTIALS.match(value)
        if not m:
            return value
        return f"{m.group(1)}:{m.group(2)}@{_decode_credential(m.group(3))}:{_decode_credential(m.group(4))}"
    m = CREDENTIALS.match(value)
    if not m:
        return value
    return f"{_decode_credential(m.group(1))}:{_decode_credential(m.group(2))}"


def _is_hex_token(value: str) -> bool:
    return len(value) >= 16 and all(c in "0123456789abcdefABCDEF" for c in value)


def _decode_slot(raw: str, index: int, nonce: bytes):
    value = raw
    if _is_hex_token(raw):
        decoded = _stream_decrypt(raw, KEY_FIELDS, nonce)
        if decoded:
            value = decoded
    value = _decode_nested_base64(value)
    if index == 7:
        value = _process_credentials(value, True)
    elif index == 11:
        value = _process_credentials(value, False)
    if value[:1] in ("{", "["):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            pass
    return value


# ----------------------------------------------------------- nonce الديناميكي
def _dynamic_nonce(password, hwid, provider, area) -> bytes:
    if hwid and not password and not provider and not area:
        material = (hwid + hwid).encode()
    else:
        material = b"".join(v.encode() for v in (password, hwid, provider, area) if v)
    nonce = bytearray(STATIC_NONCE)
    for i, b in enumerate(material[: len(nonce)]):
        nonce[i] = b
    return bytes(nonce)


def _meta(obj: dict, key: str) -> str | None:
    raw = obj.get(key)
    if not isinstance(raw, str) or not raw:
        return None
    decoded = _stream_decrypt(raw, KEY_FIELDS, STATIC_NONCE)
    return decoded or None


# ------------------------------------------------------------------- الواجهة
def decrypt(data: bytes) -> dict[str, Any]:
    outer = open_outer(data)
    if outer.get("a") == "HCCFG":
        raise HcModernNotSupported(
            "نسخة HTTP Custom الحديثة (v4/v5/n19) مشفّرة بمفاتيح أصليّة داخل المكتبة — هحاول أستخرج اللي فيها بالطرق العامة"
        )

    container = outer.get("a")
    if not isinstance(container, dict):
        raise HcError("بنية الملف غير متوقّعة (لا يوجد حقل السلات)")
    ciphertext = container.get("xy")
    delimiter = container.get("uv")
    if not isinstance(ciphertext, str) or not isinstance(delimiter, str) or not delimiter:
        raise HcError("بنية الملف غير متوقّعة (xy/uv)")

    password = _meta(outer, "e")
    hwid = _meta(container, "bb")
    provider = _meta(container, "ed")
    area = _meta(container, "fe")
    nonce = _dynamic_nonce(password, hwid, provider, area)

    stream = _stream_decrypt(ciphertext, KEY_SLOTS, STATIC_NONCE)
    if not stream:
        raise HcError("تعذّر فك خانة الإعدادات")
    slots = stream.split(delimiter)
    if len(slots) != SLOT_COUNT:
        raise HcError(f"عدد الخانات {len(slots)} بدل {SLOT_COUNT} — نسخة غير مدعومة")

    config = {}
    for index, raw in enumerate(slots):
        if index in (22, 24):
            continue
        config[TOKEN_NAMES[index]] = _decode_slot(raw, index, nonce)

    protections = {
        k: v for k, v in
        {"password": password, "hwid": hwid, "provider": provider, "area": area}.items()
        if v
    }
    return {
        "format": "hc",
        "protection": "legacy-810",
        "protections": protections,
        "dynamic_nonce": nonce.hex(),
        "config": config,
        "raw_slots": slots,
    }
