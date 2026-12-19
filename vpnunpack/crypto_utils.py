"""طبقة التشفير الأساسية (بدون أي مكتبة غير cryptography).

كل الدوال هنا مكتوبة يدويًا لعكس ما تفعله التطبيقات الأصلية:
ChaCha20 بالإصدار القديم (nonce 8 بايت + عدّاد 64 بت)، XChaCha20-Poly1305،
Poly1305 الخام، XXTEA، وAES بكل أنماطه.
"""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ----------------------------------------------------------------------------
# AES
# ----------------------------------------------------------------------------


def aes_cbc_decrypt_raw(data: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-CBC بدون إزالة أي padding (المكالمة مسؤولة عن ذلك)."""
    if not data or len(data) % 16:
        raise ValueError("cbc: bad length")
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def aes_ecb_decrypt_raw(data: bytes, key: bytes) -> bytes:
    if not data or len(data) % 16:
        raise ValueError("ecb: bad length")
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(data) + dec.finalize()


def aes_cfb_decrypt_raw(data: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    """إزالة padding متسامحة (إن كان تالفًا نُعيد البيانات كما هي)."""
    if not data or len(data) < block:
        return data
    pad = data[-1]
    if 1 <= pad <= block and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def pkcs7_unpad_strict(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block:
        raise ValueError("pkcs7: bad length")
    pad = data[-1]
    if not (1 <= pad <= block) or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("pkcs7: bad padding")
    return data[:-pad]


# ----------------------------------------------------------------------------
# ChaCha20 (الإصدار الأصلي: nonce 8 بايت، عدّاد 64 بت)
# ----------------------------------------------------------------------------


def _chacha_nonce(counter: int, nonce8: bytes) -> bytes:
    if len(nonce8) != 8:
        raise ValueError("nonce must be 8 bytes")
    return counter.to_bytes(8, "little") + nonce8


def chacha20_legacy_xor(data: bytes, key: bytes, nonce8: bytes, counter: int = 0) -> bytes:
    """تطبيق keystream الإصدار القديم (64-bit counter) على البيانات."""
    enc = Cipher(algorithms.ChaCha20(key, _chacha_nonce(counter, nonce8)), None).encryptor()
    return enc.update(data)


# ----------------------------------------------------------------------------
# HChaCha20 + XChaCha20-Poly1305 (مبني يدويًا لأن cryptography لا يوفره)
# ----------------------------------------------------------------------------

_M32 = 0xFFFFFFFF


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & _M32) | (v >> (32 - c))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha_state(key: bytes, counter: bytes, nonce: bytes) -> list[int]:
    const = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    return list(const) + list(struct.unpack("<8I", key)) + list(
        struct.unpack("<4I", counter + nonce)
    )


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    st = list(struct.unpack("<4I", b"expand 32-byte k")) + list(
        struct.unpack("<8I", key)
    ) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter(st, 0, 4, 8, 12)
        _quarter(st, 1, 5, 9, 13)
        _quarter(st, 2, 6, 10, 14)
        _quarter(st, 3, 7, 11, 15)
        _quarter(st, 0, 5, 10, 15)
        _quarter(st, 1, 6, 11, 12)
        _quarter(st, 2, 7, 8, 13)
        _quarter(st, 3, 4, 9, 14)
    return struct.pack("<8I", *(st[0:4] + st[12:16]))


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    """Poly1305 القياسي (كل بلوك 16 بايت مع البت الإضافي)."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16]
        acc = ((acc + int.from_bytes(chunk + b"\x01", "little")) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def xchacha20poly1305_decrypt(blob: bytes, key: bytes, nonce24: bytes, aad: bytes) -> bytes:
    """فك XChaCha20-Poly1305 (يتحقق من الوسم ويرفع ValueError إن فشل)."""
    if len(nonce24) != 24:
        raise ValueError("xchacha: nonce must be 24 bytes")
    if len(blob) < 16:
        raise ValueError("xchacha: short payload")
    subkey = hchacha20(key, nonce24[:16])
    nonce12 = b"\x00\x00\x00\x00" + nonce24[16:]
    ct, tag = blob[:-16], blob[-16:]

    otk = chacha20_legacy_counter0_block0(subkey, nonce12)
    mac_input = aad + b"\x00" * ((-len(aad)) % 16) + ct + b"\x00" * ((-len(ct)) % 16)
    mac_input += struct.pack("<QQ", len(aad), len(ct))
    if poly1305_mac(otk, mac_input) != tag:
        raise ValueError("xchacha: authentication failed")
    return _chacha12_xor(ct, subkey, nonce12)


def chacha20_legacy_counter0_block0(key: bytes, nonce12: bytes) -> bytes:
    """أول 32 بايت من keystream (يُستخدم كمفتاح Poly1305)."""
    enc = Cipher(algorithms.ChaCha20(key, bytes(8) + nonce12[4:]), None).encryptor()
    return enc.update(bytes(32))


def _chacha12_xor(data: bytes, key: bytes, nonce12: bytes) -> bytes:
    enc = Cipher(algorithms.ChaCha20(key, (1).to_bytes(8, "little") + nonce12[4:]), None).encryptor()
    return enc.update(data)


# ----------------------------------------------------------------------------
# XXTEA
# ----------------------------------------------------------------------------

_DELTA = 0x9E3779B9


def _xxtea_key_words(key: bytes) -> list[int]:
    raw = (key + b"\x00" * 16)[:16]
    return list(struct.unpack("<4I", raw))


def xxtea_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) < 8:
        return b""
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data[: n * 4]))
    k = _xxtea_key_words(key)
    rounds = 6 + 52 // n
    total = (rounds * _DELTA) & _M32
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, -1, -1):
            z = v[p - 1]
            mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & _M32) ^ (
                (total ^ y) + (k[(p & 3) ^ e] ^ z)
            )
            v[p] = (v[p] - (mx & _M32)) & _M32
            y = v[p]
        total = (total - _DELTA) & _M32
    return struct.pack("<%dI" % n, *v)


def xxtea_encrypt(data: bytes, key: bytes) -> bytes:
    """التشفير العكسي (يُستخدم فقط في اختبارات التحقق الذاتي)."""
    if len(data) < 8:
        data = data + b"\x00" * (8 - len(data))
    if len(data) % 4:
        data += b"\x00" * (4 - len(data) % 4)
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data))
    k = _xxtea_key_words(key)
    rounds = 6 + 52 // n
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + _DELTA) & _M32
        e = (total >> 2) & 3
        for p in range(0, n):
            y = v[(p + 1) % n]
            mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & _M32) ^ (
                (total ^ y) + (k[(p & 3) ^ e] ^ z)
            )
            v[p] = (v[p] + (mx & _M32)) & _M32
            z = v[p]
    return struct.pack("<%dI" % n, *v)


# ----------------------------------------------------------------------------
# أدوات ترميز
# ----------------------------------------------------------------------------

B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def b64decode_any(text: str) -> bytes:
    """Base64 متسامح: يحذف الفراغات ويصلح الحشو ويقبل URL-safe."""
    import base64

    clean = "".join(text.split())
    clean = clean.replace("-", "+").replace("_", "/")
    clean += "=" * (-len(clean) % 4)
    return base64.b64decode(clean)


def b64decode_with_alphabet(text: str, alphabet: str) -> bytes:
    """فك base64 بأبجدية مخصّصة (تحويل المواضع إلى الأبجدية القياسية)."""
    import base64

    table = {ord(src): ord(dst) for src, dst in zip(alphabet, B64_STD)}
    mapped = "".join(text.split())
    mapped = mapped.translate(table)
    mapped += "=" * (-len(mapped) % 4)
    return base64.b64decode(mapped)


def looks_like_json(text: str) -> bool:
    t = text.strip()
    return t[:1] in ("{", "[")


def to_text(data: bytes) -> str:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")
