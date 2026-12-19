"""NetMod ‏(.nm / nm-xxx://) — AES-128-ECB بمفاتيح معروفة."""
from __future__ import annotations

from typing import Any

from .crypto_utils import aes_ecb_decrypt_raw, b64decode_any, pkcs7_unpad_strict

KEYS = [
    b"<n3t5yn4^n3tm0d>",
    b"_netsyna_netmod_",
    b"nicetrybuddygoon",
]


class NetmodError(Exception):
    pass


def clean_payload(text: str) -> tuple[str, str]:
    text = "".join(text.split())
    scheme = ""
    if "://" in text:
        scheme, text = text.split("://", 1)
    return scheme, text + "=" * (-len(text) % 4)


def decrypt_text(text: str) -> str:
    scheme, payload = clean_payload(text)
    try:
        ciphertext = b64decode_any(payload)
    except Exception:
        raise NetmodError("الجزء المشفّر ليس base64 صالحًا")
    if not ciphertext or len(ciphertext) % 16:
        raise NetmodError("طول البيانات غير صحيح — انسخ الرابط كاملًا")

    for key in KEYS:
        try:
            plain = pkcs7_unpad_strict(aes_ecb_decrypt_raw(ciphertext, key), 16)
            decoded = plain.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        scheme = scheme[3:] if scheme.lower().startswith("nm-") else scheme
        return f"{scheme}://{decoded}" if scheme else decoded
    raise NetmodError("مفيش مفتاح معروف يفك الملف ده")


def decrypt(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise NetmodError("الملف ليس نصًا (.nm)")
    if not text:
        raise NetmodError("ملف فارغ")
    result = decrypt_text(text)
    return {"format": "netmod", "protection": "aes-ecb", "config": {"decrypted": result}}
