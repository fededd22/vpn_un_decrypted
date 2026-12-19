"""تحويل نتيجة التحليل إلى ملخّص مفهوم + نص للتيليجرام."""
from __future__ import annotations

import html
import re
from typing import Any

from . import finalize

HOST_KEY = re.compile(r"(host|hostname|server|address|remote)$", re.I)
PORT_KEY = re.compile(r"port$", re.I)
USER_KEY = re.compile(r"(username|user|login|account)$", re.I)
PASS_KEY = re.compile(r"(^|\.)(password|passwd|pwd|pass)$|[a-z]Password$|_password$", re.I)
LOCK_FLAG = re.compile(r"(block|lock|is[A-Z]|enabled)", re.I)
PAYLOAD_KEY = re.compile(r"payload", re.I)
SNI_KEY = re.compile(r"(sni|servername|hostname)$", re.I)
NAME_KEY = re.compile(r"(^|\.)(name|configname|config_name|title)$", re.I)
PROXY_KEY = re.compile(r"(^|\.)(proxy|proxyhost)$", re.I)

HOSTLIKE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,})$")


def flatten(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(flatten(v, f"{prefix}[{i}]"))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        if str(obj).strip():
            out.append((prefix, obj))
    return out


def _first(fields, pattern, pred=None):
    for path, value in fields:
        leaf = path.split(".")[-1]
        if pattern.search(leaf) or pattern.search(path):
            if pred is None or pred(value):
                return path, value
    return None, None


def build_summary(analysis: dict[str, Any]) -> dict[str, Any]:
    result = analysis.get("result") or {}
    findings = analysis.get("findings") or {}
    fields = flatten(result.get("config") if result.get("config") is not None else result)
    if result.get("decryptedLockedConfig"):
        fields.extend(flatten(result["decryptedLockedConfig"], "locked"))

    summary: dict[str, Any] = {
        "app": analysis.get("format_label"),
        "protection": result.get("protection") or "—",
        "name": None,
        "server": None,
        "port": None,
        "user": None,
        "password": None,
        "payload": None,
        "sni": None,
        "proxy": None,
        "links": findings.get("links", [])[:10],
        "ssh": findings.get("ssh", [])[:10],
        "servers": (findings.get("hosts") or [])[:10],
        "socks": (findings.get("ssl") or [])[:10],
        "notes": [],
    }

    _, name = _first(fields, NAME_KEY)
    if name:
        summary["name"] = str(name)[:120]

    path, host = _first(fields, HOST_KEY, lambda v: bool(HOSTLIKE.match(str(v).strip())))
    if host:
        summary["server"] = str(host).strip()
        parent = path.rsplit(".", 1)[0] if "." in path else ""
        for p, v in fields:
            leaf = p.split(".")[-1].lower()
            if not leaf.endswith("port") or not str(v).isdigit():
                continue
            same_parent = (p.rsplit(".", 1)[0] if "." in p else "") == parent
            if same_parent:
                summary["port"] = v
                break

    _, port = _first(fields, PORT_KEY, lambda v: str(v).isdigit() and 0 < int(v) < 65536)
    if summary["port"] is None and port:
        summary["port"] = port

    _, user = _first(fields, USER_KEY, lambda v: len(str(v)) < 64)
    if user:
        summary["user"] = str(user)
    pwd_candidates = [(p, v) for p, v in fields if not LOCK_FLAG.search(p.split(".")[-1])]
    _, pwd = _first(
        pwd_candidates,
        PASS_KEY,
        lambda v: len(str(v)) < 128
        and not str(v).lower().startswith("hex:")
        and not any(word in str(v).lower() for word in ("true", "false", "lock", "block"))
        and not isinstance(v, bool),
    )
    if pwd:
        summary["password"] = str(pwd)

    payload_path, payload = _first(fields, PAYLOAD_KEY, lambda v: len(str(v)) > 8)
    if payload:
        summary["payload"] = str(payload)

    _, sni = _first(fields, SNI_KEY, lambda v: bool(HOSTLIKE.match(str(v).strip())))
    if sni:
        summary["sni"] = str(sni).strip()

    _, proxy = _first(fields, PROXY_KEY, lambda v: bool(HOSTLIKE.match(str(v).strip())))
    if proxy:
        summary["proxy"] = str(proxy).strip()

    if not summary["server"] and summary["ssh"]:
        summary["server"] = summary["ssh"][0].get("host")
        summary["port"] = summary["port"] or summary["ssh"][0].get("port")
    if not summary["server"] and summary["servers"]:
        summary["server"] = summary["servers"][0].get("host")
        summary["port"] = summary["port"] or summary["servers"][0].get("port")

    decrypted = None
    if isinstance(result.get("config"), dict):
        decrypted = result["config"].get("decrypted")
    if isinstance(decrypted, str) and decrypted:
        summary["links"] = [decrypted] + [l for l in summary["links"] if l != decrypted]

    if analysis.get("format") == "generic":
        summary["notes"].append("الصيغة غير معروفة — الرقم ده استخراج عام (روابط/سيرفرات) من الملف")
    for attempt in analysis.get("attempts") or []:
        if "حديثة" in attempt.get("error", ""):
            summary["notes"].append(attempt["error"])
            break
    else:
        if analysis.get("attempts"):
            summary["notes"].append(
                "محاولات فشلت: " + ", ".join(a["format"] for a in analysis["attempts"])
            )
    if result.get("protections"):
        summary["notes"].append("حماية الملف: " + str(result["protections"])[:200])

    # --- الإعداد النهائي الجاهز (من داخل الطبقات: Xray / Trojan / VLESS ...)
    final = finalize.finalize(result)
    summary["final"] = final
    if final["configs"]:
        best = final["configs"][0]
        summary["protocol"] = str(best.get("protocol") or "").upper() or None
        summary["server"] = best.get("address") or summary["server"]
        summary["port"] = best.get("port") or summary["port"]
        if best.get("password"):
            summary["password"] = best["password"]
        if best.get("sni"):
            summary["sni"] = best["sni"]
        summary["host_header"] = best.get("host_header") or None
        summary["path"] = best.get("path") or None
        summary["network"] = best.get("network") or None
        summary["security"] = best.get("security") or None
        summary["links"] = final["links"] + [
            link for link in summary["links"] if link not in final["links"]
        ]
        summary["notes"] = final["notes"] + summary["notes"]

    return summary


def _esc(value: Any) -> str:
    return html.escape(str(value)) if value is not None else "—"


def to_telegram_html(analysis: dict[str, Any], summary: dict[str, Any], max_payload: int = 600) -> str:
    header = "✅ <b>اتقفل الملف</b>" if analysis.get("ok") else "🔎 <b>استخراج عام (فك جزئي)</b>"
    lines = [header, f"📦 النوع: <b>{_esc(summary['app'])}</b>"]
    if summary["protection"] and summary["protection"] != "—":
        lines.append(f"🔐 الحماية: <code>{_esc(summary['protection'])}</code>")
    if summary["name"]:
        lines.append(f"🏷️ الاسم: <b>{_esc(summary['name'])}</b>")

    final = summary.get("final") or {}
    configs = final.get("configs") or []
    if configs:
        best = configs[0]
        lines.append("")
        lines.append("📡 <b>الإعداد النهائي — جاهز للاستخدام</b>")
        proto = str(best.get("protocol") or "").upper()
        mode = "/".join(
            part
            for part in (str(best.get("network") or ""), str(best.get("security") or ""))
            if part and part != "none"
        )
        lines.append(f"• النوع: <b>{_esc(proto)}</b>" + (f"  ({_esc(mode)})" if mode else ""))
        lines.append(f"• السيرفر: <code>{_esc(best.get('address'))}</code>")
        lines.append(f"• البورت: <code>{_esc(best.get('port'))}</code>")
        if best.get("password"):
            lines.append(f"• الباسورد: <code>{_esc(best['password'])}</code>")
        if best.get("uuid"):
            lines.append(f"• UUID: <code>{_esc(best['uuid'])}</code>")
            if best.get("flow"):
                lines.append(f"• Flow: <code>{_esc(best['flow'])}</code>")
        if best.get("path"):
            lines.append(f"• المسار: <code>{_esc(best['path'])}</code>")
        if best.get("host_header"):
            lines.append(f"• Host: <code>{_esc(best['host_header'])}</code>")
        if best.get("sni"):
            lines.append(f"• SNI: <code>{_esc(best['sni'])}</code>")
        if len(configs) > 1:
            lines.append(f"ℹ️ فيه {len(configs)} احتمال للإعداد — كلهن في ملف JSON تحت.")
    elif summary["server"] or summary["port"]:
        lines.append("")
        lines.append("🌐 <b>السيرفر</b>")
        if summary["server"]:
            lines.append(f"• الهوست: <code>{_esc(summary['server'])}</code>")
        if summary["port"]:
            lines.append(f"• البورت: <code>{_esc(summary['port'])}</code>")
        if summary["user"]:
            lines.append(f"• اليوزر: <code>{_esc(summary['user'])}</code>")
        if summary["password"]:
            lines.append(f"• الباسورد: <code>{_esc(summary['password'])}</code>")
        if summary["sni"]:
            lines.append(f"• SNI: <code>{_esc(summary['sni'])}</code>")

    if summary["payload"]:
        payload = summary["payload"]
        if len(payload) > max_payload:
            payload = payload[:max_payload] + " …(الملف فيه الباقي)"
        lines.append("")
        lines.append("🧩 <b>البايلود</b>")
        lines.append(f"<pre>{html.escape(payload)}</pre>")

    if summary["ssh"]:
        lines.append("")
        lines.append("🔑 <b>بيانات SSH</b>")
        for item in summary["ssh"][:5]:
            lines.append(
                f"• <code>{_esc(item['user'])}:{_esc(item['password'])}@{_esc(item['host'])}:{_esc(item['port'])}</code>"
            )

    if summary["links"]:
        lines.append("")
        lines.append("🔗 <b>روابط جاهزة</b>")
        for link in summary["links"][:4]:
            lines.append(f"<code>{html.escape(link)}</code>")
        if len(summary["links"]) > 4:
            lines.append("… والباقي في ملف الروابط")

    if summary["socks"]:
        lines.append("")
        lines.append("🧦 <b>سيرفرات/بروكسي</b>")
        for item in summary["socks"][:6]:
            lines.append(f"<code>{html.escape(item['raw'])}</code>")

    if summary["notes"]:
        lines.append("")
        for note in summary["notes"][:3]:
            lines.append(f"ℹ️ {html.escape(note)}")

    text = "\n".join(lines)
    if len(text) > 3900:
        text = text[:3900] + "\n…(الباقي في ملف JSON)"
    return text


def to_plain(analysis: dict[str, Any], summary: dict[str, Any]) -> str:
    out = [f"النوع: {summary['app']}", f"الحماية: {summary['protection']}"]
    for key, label in (
        ("name", "الاسم"),
        ("server", "الهوست"),
        ("port", "البورت"),
        ("user", "اليوزر"),
        ("password", "الباسورد"),
        ("sni", "SNI"),
    ):
        if summary.get(key):
            out.append(f"{label}: {summary[key]}")
    if summary.get("payload"):
        out.append("البايلود:")
        out.append(summary["payload"])
    if summary.get("ssh"):
        out.append("SSH:")
        for item in summary["ssh"]:
            out.append(f"  {item['user']}:{item['password']}@{item['host']}:{item['port']}")
    if summary.get("links"):
        out.append("روابط:")
        out.extend(f"  {link}" for link in summary["links"])
    if summary.get("socks"):
        out.append("سيرفرات:")
        out.extend(f"  {item['raw']}" for item in summary["socks"])
    return "\n".join(out)
