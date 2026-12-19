"""محرّك التحليل: يكتشف الصيغة ويفكّها ويرجّع نتيجة موحّدة."""
from __future__ import annotations

import json
import os
from typing import Any

from . import dark, ehi, generic, hc, netmod, ssc

FORMAT_LABELS = {
    "ehi": "HTTP Injector (.ehi)",
    "hc": "HTTP Custom (.hc)",
    "ssc": "SSH Custom (.ssc)",
    "netmod": "NetMod (.nm)",
    "dark": "Dark Tunnel (.dark)",
    "generic": "استخراج عام",
}

_DECODERS = {
    "ehi": ehi.decrypt,
    "hc": hc.decrypt,
    "ssc": ssc.decrypt,
    "netmod": netmod.decrypt,
    "dark": dark.decrypt,
}

_EXT_MAP = {
    ".ehi": ["ehi"],
    ".hc": ["hc"],
    ".ssc": ["ssc"],
    ".nm": ["netmod"],
    ".dark": ["dark"],
}


def detect(data: bytes, filename: str = "") -> list[str]:
    """يرجّع ترتيب المحاولات المنطقي حسب الامتداد والمحتوى."""
    order: list[str] = []
    ext = os.path.splitext(filename.lower())[1]
    order.extend(_EXT_MAP.get(ext, []))

    head = data[:4096].lstrip()
    try:
        text_head = head.decode("utf-8", "ignore")
    except Exception:
        text_head = ""

    low = text_head.lower()
    if "darktunnel://" in low or '"encryptedlockedconfig"' in low:
        order.insert(0, "dark")
    if low.startswith("nm-") or "nm-vless" in low or "nm-trojan" in low:
        order.insert(0, "netmod")
    if low.startswith("ssc://"):
        order.insert(0, "ssc")

    for name in ("ehi", "hc", "ssc", "netmod", "dark"):
        if name not in order:
            order.append(name)
    return order


def _unwrap_variants(data: bytes) -> list[bytes]:
    """نسخ مفكوكة من base64/hex (الناس كتير بتبعت الإعداد مشفّر مرتين)."""
    variants: list[bytes] = []
    frontier = [data]
    for _ in range(3):
        nxt = []
        for blob in frontier:
            for sub in (generic._try_b64(blob), generic._try_hex(blob)):
                if sub and sub != blob and sub not in variants and len(sub) < 8 * 1024 * 1024:
                    variants.append(sub)
                    nxt.append(sub)
        frontier = nxt
        if not frontier:
            break
    return variants[:8]


def analyze(data: bytes, filename: str = "") -> dict[str, Any]:
    attempts: list[dict[str, str]] = []
    result = None
    fmt = None

    sources = [data] + _unwrap_variants(data)
    for source in sources:
        for name in detect(source, filename):
            try:
                result = _DECODERS[name](source)
                fmt = name
                break
            except hc.HcModernNotSupported as exc:
                attempts.append({"format": name, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001 - كل فشل يعني فقط "جرّب غيره"
                attempts.append({"format": name, "error": f"{type(exc).__name__}: {exc}"})
                continue
        if result is not None:
            break

    parsed = None
    if result is not None:
        parsed = result.get("config")
    else:
        fmt = "generic"
        parsed = generic.try_json(data.decode("utf-8", "ignore"))

    findings = generic.extract(data, parsed)
    if result is not None:
        nested_text = json.dumps(result, ensure_ascii=False, default=str).encode()
        nested = generic.extract(nested_text, result.get("config"))
        for key in ("links", "ssh", "hosts", "sni", "payloads"):
            merged = list(findings.get(key, []))
            for item in nested.get(key, []):
                if item not in merged:
                    merged.append(item)
            findings[key] = merged
        if not findings.get("ssl"):
            findings["ssl"] = nested.get("ssl", [])

    return {
        "ok": result is not None,
        "format": fmt,
        "format_label": FORMAT_LABELS.get(fmt, fmt),
        "result": result,
        "findings": findings,
        "attempts": attempts,
        "json_text": json.dumps(result, ensure_ascii=False, indent=2, default=str)
        if result
        else None,
    }
