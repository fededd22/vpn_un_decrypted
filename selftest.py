"""تحقّق ذاتي: نبني ملفات مشفّرة بنفس الخوارزميات ثم نفكّها بالمحرّك.

    python selftest.py

أي فشل هنا يعني خطأ في التنفيذ (مش في الملف الأصلي).
"""
from __future__ import annotations

import base64
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from vpnunpack import analyze, build_summary, to_plain, to_telegram_html
from vpnunpack import dark, ehi, hc, ssc
from vpnunpack.crypto_utils import (
    chacha20_legacy_xor,
    poly1305_mac,
    xxtea_encrypt,
)


def aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    pad = 16 - len(data) % 16
    data = data + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    pad = 16 - len(data) % 16
    data = data + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def aes_cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CFB(iv)).encryptor()
    return enc.update(data) + enc.finalize()


# ------------------------------------------------------------------- EHI
def build_ehi(config: dict) -> bytes:
    inner_iv = os.urandom(16)
    plaintext = json.dumps(config).encode()
    body = plaintext + b"\x00" * (-len(plaintext) % 4)
    body += struct.pack("<I", len(plaintext))
    xx = xxtea_encrypt(body, ehi.XXTEA_KEY)
    inner_ct = aes_cbc_encrypt(xx, ehi.L2_KEY, inner_iv)
    layer1 = (
        base64.b64encode(inner_iv).decode() + ":x:" + base64.b64encode(inner_ct).decode()
    ).encode()
    payload = aes_cbc_encrypt(layer1, ehi.L1_KEY, bytes.fromhex(ehi.OUTER_IVS[0][1]))
    header = (
        len("meta").to_bytes(2, "big")
        + b"meta"
        + bytes(8)
        + len("cfg").to_bytes(2, "big")
        + b"cfg"
        + len(payload).to_bytes(4, "big")
        + bytes(8)
    )
    return header + payload


# -------------------------------------------------------------------- HC
def _hc_hex(text: str, key: bytes, nonce: bytes) -> str:
    ct = chacha20_legacy_xor(text.encode(), key, nonce, counter=1)
    return (ct + os.urandom(16)).hex()


def build_hc(slots: list[str], password: str = "https://t.me/test") -> bytes:
    delimiter = "|"
    stream = _hc_hex(delimiter.join(slots), hc.KEY_SLOTS, hc.STATIC_NONCE)
    outer = {
        "a": {"xy": stream, "uv": delimiter},
        "e": _hc_hex(password, hc.KEY_FIELDS, hc.STATIC_NONCE),
    }
    payload = aes_cbc_encrypt_free = json.dumps(outer).encode()
    ct = chacha20_legacy_xor(payload, hc.KEY_FILE, hc.STATIC_NONCE, counter=1)
    hex_text = (ct + os.urandom(16)).hex()
    mapped = bytes(
        ord(ch) ^ hc.OUTER_XOR_KEY[i % len(hc.OUTER_XOR_KEY)] for i, ch in enumerate(hex_text)
    )
    return mapped.decode("latin-1").encode("latin-1")


# ----------------------------------------------------------------- NetMod
def build_netmod(obj: dict) -> bytes:
    body = json.dumps(obj).encode()
    ct = aes_ecb_encrypt(body, b"_netsyna_netmod_")
    return ("nm-vless://" + base64.b64encode(ct).decode()).encode()


# -------------------------------------------------------------------- SSC
def _ssc_aead(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
    ct = chacha20_legacy_xor(plaintext, key, nonce, counter=1)
    poly_key = chacha20_legacy_xor(bytes(32), key, nonce, counter=0)
    tag = poly1305_mac(poly_key, (0).to_bytes(8, "little") + ct + len(ct).to_bytes(8, "little"))
    return ct + tag


def build_ssc(profile_fields: dict[str, str], user_key: str) -> bytes:
    nonce = bytes.fromhex(user_key[16:32][::-1] + "68" + user_key[:16])[:8]
    profile = {"b": user_key, "e": "test-config", "m": "443", "z": "22"}
    for field, value in profile_fields.items():
        ct = chacha20_legacy_xor(value.encode() + b"\x00" * 8, ssc.L3_KEY, nonce, counter=1)
        profile[field] = ct.hex()
    outer = {"a": [profile]}
    return _ssc_aead(json.dumps(outer).encode(), ssc.L1_KEY, ssc.FIXED_NONCE).hex().encode()


# ------------------------------------------------------------------- Dark
def _mp_pack(value) -> bytes:
    if value is None:
        return b"\xc0"
    if value is True:
        return b"\xc3"
    if value is False:
        return b"\xc2"
    if isinstance(value, int):
        if 0 <= value < 128:
            return bytes([value])
        if 0 <= value < 256:
            return b"\xcc" + bytes([value])
        return b"\xcd" + struct.pack(">H", value)
    if isinstance(value, str):
        raw = value.encode()
        if len(raw) < 32:
            return bytes([0xA0 | len(raw)]) + raw
        return b"\xd9" + bytes([len(raw)]) + raw
    if isinstance(value, bytes):
        return b"\xc4" + bytes([len(value)]) + value
    if isinstance(value, list):
        return bytes([0x90 | len(value)]) + b"".join(_mp_pack(v) for v in value)
    if isinstance(value, dict):
        out = bytes([0x80 | len(value)])
        for k, v in value.items():
            out += _mp_pack(k) + _mp_pack(v)
        return out
    raise TypeError(type(value))


def build_dark() -> bytes:
    inner = {
        "SshConfig": {"host": "1.2.3.4", "port": 22},
        "EncryptedSshConfig": aes_cfb_encrypt(
            json.dumps({"host": "5.6.7.8", "username": "root", "password": "secret"}).encode(),
            dark.INNER_KEY,
            dark.IV,
        ),
        "EncryptedSni": aes_cfb_encrypt(b"cdn.example.com", dark.INNER_KEY, dark.IV),
    }
    outer = {
        "LockedAppConfig": {"App": "DarkTunnel", "Version": 3},
        "EncryptedLockedConfig": aes_cfb_encrypt(_mp_pack(inner), dark.INNER_KEY, dark.IV),
    }
    payload = aes_cfb_encrypt(_mp_pack(outer), dark.OUTER_KEY, dark.IV)
    return json.dumps({"encryptedLockedConfig": base64.b64encode(payload).decode()}).encode()


# ------------------------------------------------------------------ tests
def check(label: str, condition: bool, detail: str = "") -> bool:
    print(f"{'✅' if condition else '❌'} {label} {detail if not condition else ''}")
    return condition


def main() -> int:
    ok = True

    # --- EHI
    ehi_cfg = {
        "configName": "MyProfile",
        "configHost": "server.example.com",
        "configPort": 443,
        "configUsername": "root",
        "configPassword": "p@ss",
        "configMessage": "",
        "configPayload": "CONNECT server.example.com:443 HTTP/1.1[crlf]Host: x[crlf][crlf]",
    }
    data = build_ehi(ehi_cfg)
    res = analyze(data, "sample.ehi")
    ok &= check("EHI: يُكتشف ويُفكّ", res["ok"] and res["format"] == "ehi", json.dumps(res["attempts"]))
    if res["ok"]:
        cfg = res["result"]["config"]
        ok &= check("EHI: الهوست صح", cfg.get("configHost") == "server.example.com", str(cfg.get("configHost")))
        ok &= check("EHI: اليوزر صح", cfg.get("configUsername") == "root")
    summary = build_summary(res)
    ok &= check("EHI: الملخّص يطلّع السيرفر", summary["server"] == "server.example.com", str(summary))
    ok &= check("EHI: الملخّص يطلّع اليوزر", summary["user"] == "root", str(summary["user"]))

    # --- HC
    slots = ["x"] * hc.SLOT_COUNT
    slots[0] = "CONNECT host.example.com:443 HTTP/1.1[crlf]Host: host.example.com[crlf][crlf]"
    slots[7] = "root:22@9.9.9.9:mypass"
    slots[12] = "sni.example.com"
    slots[18] = "Config-Name"
    hc_bytes = build_hc(slots)
    res = analyze(hc_bytes, "sample.hc")
    ok &= check("HC: يُكتشف ويُفكّ", res["ok"] and res["format"] == "hc", json.dumps(res["attempts"]))
    if res["ok"]:
        cfg = res["result"]["config"]
        ok &= check("HC: البايلود صح", "CONNECT host.example.com" in str(cfg.get("payload", "")), str(cfg.get("payload")))
        ok &= check("HC: SNI صح", cfg.get("sni") == "sni.example.com", str(cfg.get("sni")))
        ok &= check("HC: اسم الإعداد", cfg.get("name") == "Config-Name", str(cfg.get("name")))
        ok &= check("HC: بيانات SSH", "9.9.9.9" in str(cfg.get("sshField")), str(cfg.get("sshField")))
    summary = build_summary(res)
    ok &= check("HC: الملخّص يطلّع SNI", summary["sni"] == "sni.example.com", str(summary["sni"]))

    # --- NetMod
    nm_obj = {"host": "nm.example.com", "port": 443, "uuid": "abc-123"}
    res = analyze(build_netmod(nm_obj), "sample.nm")
    ok &= check("NetMod: يُفكّ", res["ok"] and res["format"] == "netmod", json.dumps(res["attempts"]))
    if res["ok"]:
        text = res["result"]["config"]["decrypted"]
        ok &= check("NetMod: vless صحيح", text.startswith("vless://") and "nm.example.com" in text, text)

    # --- SSC
    ssc_bytes = build_ssc({"g": "CONNECT s.example.com:443", "l": "sni.example.com"}, "a" * 16 + "b" * 16)
    res = analyze(ssc_bytes, "sample.ssc")
    ok &= check("SSC: يُفكّ", res["ok"] and res["format"] == "ssc", json.dumps(res["attempts"]))
    if res["ok"]:
        profile = res["result"]["config"]["CONFIGS"][0]
        ok &= check("SSC: البايلود", "CONNECT s.example.com" in str(profile.get("PAYLOAD")), str(profile.get("PAYLOAD")))
        ok &= check("SSC: SNI", profile.get("SNI_OR_HOST") == "sni.example.com", str(profile.get("SNI_OR_HOST")))

    # --- Dark
    res = analyze(build_dark(), "sample.dark")
    ok &= check("Dark: يُفكّ", res["ok"] and res["format"] == "dark", json.dumps(res["attempts"]))
    if res["ok"]:
        inner = res["result"]["decryptedLockedConfig"]["DecryptedInnerConfig"]
        ok &= check("Dark: ssh host", "5.6.7.8" in json.dumps(inner), json.dumps(inner)[:200])
        ok &= check("Dark: sni", "cdn.example.com" in json.dumps(inner))

    # --- Generic (قائمة socks)
    socks = b"1.1.1.1:1080\nuser:pass@2.2.2.2:8080\n# comment\n"
    res = analyze(socks, "list.txt")
    ok &= check("Generic: قائمة سوكس", len(res["findings"]["ssl"]) == 2, str(res["findings"]["ssl"]))

    # --- HTML output sanity
    res = analyze(ehi_bytes := build_ehi(ehi_cfg), "x.ehi")
    html_out = to_telegram_html(res, build_summary(res))
    ok &= check("HTML: يحتوي الهوست", "server.example.com" in html_out)
    ok &= check("HTML: بدون HTML خام", "<script" not in html_out)

    # --- ملف مشفّر بـ base64 ثلاث مرات
    nested = base64.b64encode(base64.b64encode(base64.b64encode(build_ehi(ehi_cfg))))
    res = analyze(nested, "nested.b64")
    ok &= check("Base64 متعدد الطبقات", res["ok"] and res["format"] == "ehi", str(res["attempts"])[-160:])

    # --- ملف تالف مايكسرش البوت
    try:
        analyze(os.urandom(3000), "junk.bin")
        ok &= check("ملف عشوائي بدون كراش", True)
    except Exception as exc:  # noqa: BLE001
        ok &= check("ملف عشوائي بدون كراش", False, str(exc))

    print("\n" + ("كل الاختبارات نجحت ✅" if ok else "فيه اختبارات فاشلة ❌"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
