#!/usr/bin/env python3
"""بوت تيليجرام لفك تشفير إعدادات تطبيقات VPN / الأنفاق.

    BOT_TOKEN=123:ABC python bot.py

يدعم: HTTP Injector (.ehi) · HTTP Custom (.hc) · SSH Custom (.ssc)
       NetMod (.nm / nm-xxx://) · Dark Tunnel (.dark / darktunnel://)
       وأي ملف تاني (استخراج عام: روابط، SSH، socks/ip:port، payload).
"""
from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

try:
    from telegram import (
        InlineKeyboardButton,
        InlineKeyboardMarkup,
        InputFile,
        Update,
    )
    from telegram.constants import ChatAction, ParseMode
    from telegram.ext import (
        Application,
        CallbackQueryHandler,
        CommandHandler,
        ContextTypes,
        MessageHandler,
        filters,
    )
except ImportError:  # pragma: no cover
    print("لازم تثبّت المكتبة الأول:  pip install -r requirements.txt", file=sys.stderr)
    raise

from vpnunpack import analyze, build_summary, to_telegram_html

# تحميل .env لو موجود (اختياري)
try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # noqa: BLE001
    pass

# ------------------------------------------------------------------ إعدادات
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS = {
    int(x) for x in os.getenv("ADMIN_IDS", "").replace(" ", "").split(",") if x.strip().isdigit()
} or {1726923679}
MAX_FILE_MB = int(os.getenv("MAX_FILE_MB", "8"))
RATE_LIMIT_FILES = int(os.getenv("RATE_LIMIT_FILES", "12"))   # عدد الملفات
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW", "300"))  # كل كام ثانية
LOG_FILE = os.getenv("LOG_FILE", "vpnunpack.log")

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    level=logging.INFO,
    handlers=[logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler()],
)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("vpnunpack-bot")

_usage: dict[int, deque] = defaultdict(deque)
_stats = {"files": 0, "texts": 0, "fails": 0, "users": set()}

# ------------------------------------------------------- حالة البوت (عام/خاص)
STATE_FILE = os.getenv("STATE_FILE", "bot_state.json")
_state: dict = {"mode": "public", "allowed": set(), "users": set()}


def _load_state() -> None:
    try:
        raw = json.loads(Path(STATE_FILE).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return
    mode = raw.get("mode")
    _state["mode"] = mode if mode in ("public", "private") else "public"
    _state["allowed"] = {int(x) for x in raw.get("allowed", []) if str(x).isdigit()}
    _state["users"] = {int(x) for x in raw.get("users", []) if str(x).isdigit()}


def _save_state() -> None:
    payload = {
        "mode": _state["mode"],
        "allowed": sorted(_state["allowed"]),
        "users": sorted(_state["users"]),
    }
    try:
        Path(STATE_FILE).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception:  # noqa: BLE001
        log.exception("مش قادر أحفظ الحالة")


def _is_admin(user_id: int) -> bool:
    return user_id in ADMIN_IDS


def _can_use(user_id: int) -> bool:
    if _is_admin(user_id):
        return True
    if _state["mode"] == "public":
        return True
    return user_id in _state["allowed"]


def _mode_line() -> str:
    if _state["mode"] == "public":
        return "🌐 <b>الوضع:</b> عام — أي حد يقدر يستخدم البوت"
    return f"🔒 <b>الوضع:</b> خاص — المسموح ليهم {len(_state['allowed'])} مستخدم غير الأدمن"


def _admin_panel() -> InlineKeyboardMarkup:
    pub = "🌐 عام ✅" if _state["mode"] == "public" else "🌐 خلّيه عام"
    prv = "🔒 خاص ✅" if _state["mode"] == "private" else "🔒 خلّيه خاص"
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(pub, callback_data="mode:public")],
            [InlineKeyboardButton(prv, callback_data="mode:private")],
            [InlineKeyboardButton("📊 إحصائيات", callback_data="adm:stats")],
            [
                InlineKeyboardButton(
                    "📣 رسالة جماعية", callback_data="adm:bc_info"
                )
            ],
        ]
    )


_load_state()

SUPPORTED = (
    "📦 <b>الملفات المدعومة</b>\n"
    "• <code>.ehi</code> — HTTP Injector\n"
    "• <code>.hc</code> — HTTP Custom\n"
    "• <code>.ssc</code> — SSH Custom\n"
    "• <code>.nm</code> أو <code>nm-xxx://</code> — NetMod\n"
    "• <code>.dark</code> أو <code>darktunnel://</code> — Dark Tunnel\n"
    "• أي ملف/نص تاني → استخراج عام (SSH · روابط · socks/ip:port · payload)"
)


def _menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("📖 إزاي أستخدمه", callback_data="help")],
            [
                InlineKeyboardButton("📢 القناة", url=os.getenv("CHANNEL_URL", "https://t.me/")),
            ],
        ]
    )


def _rate_ok(user_id: int) -> bool:
    now = time.time()
    bucket = _usage[user_id]
    while bucket and now - bucket[0] > RATE_LIMIT_WINDOW:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_FILES:
        return False
    bucket.append(now)
    return True


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg:
        return
    user = update.effective_user
    text = (
        "👋 <b>بوت فك تشفير إعدادات VPN</b>\n\n"
        "ابعتلي ملف أو نص مشفّر وأنا أطلّعلك الإعدادات جوّاه:\n"
        "السيرفر · البورت · اليوزر · الباسورد · البايلود · SNI · الروابط\n\n"
        f"{SUPPORTED}\n\n"
        "⚠️ للاستخدام الشخصي على إعداداتك أنت. الملفات مش بتتخزّن بعد الفك."
    )
    if user and _is_admin(user.id):
        text += (
            "\n\n👑 <b>أنت المتحكّم في البوت</b>\n"
            f"{_mode_line()}\n\n"
            "<b>الأوامر:</b>\n"
            "/panel — لوحة التحكم\n"
            "/public — يبقى عام للكل\n"
            "/private — يبقى خاص بيك\n"
            "/allow ايدي — تضيف حد في الوضع الخاص\n"
            "/deny ايدي — تشيله\n"
            "/users — قائمة المسموح ليهم\n"
            "/broadcast نص — رسالة لكل اللي استخدموا البوت"
        )
        await msg.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=_admin_panel())
        return
    if user and not _can_use(user.id):
        await msg.reply_text(
            "🔒 البوت خاص دلوقتي — الاستخدام مقفول.\n"
            "لو محتاج إذن، كلّم صاحب البوت."
        )
        return
    await msg.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=_menu())


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def on_help_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query:
        await query.answer()
        await start(update, context)


async def on_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    doc = msg.document if msg else None
    if not msg or not doc:
        return
    user = update.effective_user

    if not _can_use(user.id):
        await msg.reply_text(
            "🔒 البوت خاص دلوقتي — الاستخدام مقفول.\nلو محتاج إذن، كلّم صاحب البوت."
        )
        return

    if not _rate_ok(user.id):
        await msg.reply_text("⏳ استنى شوية — بعتّ ملفات كتير في وقت قصير. جرّب بعد دقيقة.")
        return

    if doc.file_size and doc.file_size > MAX_FILE_MB * 1024 * 1024:
        await msg.reply_text(f"❌ الملف أكبر من {MAX_FILE_MB} ميجا — مش هعرف أعالجه.")
        return

    await msg.chat.send_action(ChatAction.TYPING)
    status = await msg.reply_text("⏳ بفك الملف…")

    try:
        incoming = await (await doc.get_file()).download_as_bytearray()
    except Exception:  # noqa: BLE001
        await status.edit_text("❌ مش قادر أنزّل الملف من تيليجرام — ابعتّه تاني.")
        return

    data = bytes(incoming)
    filename = doc.file_name or "file.bin"

    try:
        result = await asyncio.to_thread(analyze, data, filename)
    except Exception:  # noqa: BLE001
        log.exception("analyze failed")
        _stats["fails"] += 1
        await status.edit_text("❌ حصل خطأ وأنا بفك الملف ده. لو ممكن ابعتهولي تاني أو ابعت نوع التطبيق.")
        return

    _stats["files"] += 1
    _stats["users"].add(user.id)
    _state["users"].add(user.id)
    _save_state()

    summary = build_summary(result)
    if not result["ok"] and not any(
        result["findings"].get(k) for k in ("links", "ssh", "hosts", "ssl", "payloads")
    ):
        _stats["fails"] += 1
        await status.edit_text(
            "❌ مش قادر أفك الملف ده.\n"
            "ممكن يكون نسخة مشفّرة بمفتاح خاص بالتطبيق، أو الملف ناقص.\n"
            "ابعتلي اسم التطبيق والنسخة وأنا أحاول تاني.",
        )
        return

    body = to_telegram_html(result, summary)
    await status.edit_text(body, parse_mode=ParseMode.HTML, disable_web_page_preview=True)

    name = Path(filename).stem or "config"
    if result["json_text"]:
        buffer = io.BytesIO(result["json_text"].encode("utf-8"))
        await msg.reply_document(
            InputFile(buffer, filename=f"{name}-decrypted.json"),
            caption="📄 الإعدادات كاملة بصيغة JSON (الطبقات كلها)",
        )

    final = summary.get("final") or {}
    if final.get("configs"):
        payload = {
            "configs": final["configs"],
            "links": final.get("links", []),
            "notes": final.get("notes", []),
            "xray": final.get("xray"),
        }
        await msg.reply_document(
            InputFile(
                io.BytesIO(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")),
                filename=f"{name}-ready.json",
            ),
            caption="✅ الإعداد النهائي الجاهز + إعداد Xray شغّال على 127.0.0.1:10808",
        )
        if final.get("links"):
            links_text = "\n".join(final["links"]) + "\n"
            await msg.reply_document(
                InputFile(io.BytesIO(links_text.encode("utf-8")), filename=f"{name}-links.txt"),
                caption="🔗 روابط المشاركة الجاهزة",
            )


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not msg.text:
        return
    text = msg.text.strip()
    if text.startswith("/"):
        return
    if not _can_use(update.effective_user.id):
        await msg.reply_text(
            "🔒 البوت خاص دلوقتي — الاستخدام مقفول.\nلو محتاج إذن، كلّم صاحب البوت."
        )
        return
    if len(text) < 20:
        await msg.reply_text("ابعتلي ملف الإعداد أو الرابط المشفّر كامل (nm-… / darktunnel:// / ssc://).")
        return
    if not _rate_ok(update.effective_user.id):
        await msg.reply_text("⏳ استنى شوية وجرّب تاني.")
        return

    status = await msg.reply_text("⏳ بفك النص…")
    try:
        result = await asyncio.to_thread(analyze, text.encode("utf-8"), "")
    except Exception:  # noqa: BLE001
        log.exception("text analyze failed")
        await status.edit_text("❌ مش قادر أفك النص ده.")
        return

    _stats["texts"] += 1
    _state["users"].add(update.effective_user.id)
    _save_state()
    summary = build_summary(result)
    if not result["ok"] and not any(
        result["findings"].get(k) for k in ("links", "ssh", "hosts", "ssl", "payloads")
    ):
        _stats["fails"] += 1
        await status.edit_text("❌ النص مش صيغة معروفة عندي. جرّب تبعت الملف نفسه.")
        return

    await status.edit_text(
        to_telegram_html(result, summary), parse_mode=ParseMode.HTML, disable_web_page_preview=True
    )


async def stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not _is_admin(user.id):
        return
    await update.effective_message.reply_text(
        "📊 <b>إحصائيات</b>\n"
        f"{_mode_line()}\n"
        f"ملفات: {_stats['files']}\n"
        f"نصوص: {_stats['texts']}\n"
        f"فشل: {_stats['fails']}\n"
        f"مستخدمين شافوا البوت: {len(_state['users'])}",
        parse_mode=ParseMode.HTML,
        reply_markup=_admin_panel(),
    )


def _admin_only(update: Update) -> bool:
    u = update.effective_user
    return bool(u and _is_admin(u.id))


async def panel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    await update.effective_message.reply_text(
        "👑 <b>لوحة تحكم البوت</b>\n\n"
        f"{_mode_line()}\n\n"
        "دوس على الزرار اللي تحبه، أو استخدم الأوامر:\n"
        "/public عام · /private خاص\n"
        "/allow ايدي · /deny ايدي · /users\n"
        "/broadcast نص",
        parse_mode=ParseMode.HTML,
        reply_markup=_admin_panel(),
    )


async def public_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    _state["mode"] = "public"
    _save_state()
    await update.effective_message.reply_text(
        "🌐 تمام — البوت بقى <b>عام</b>، أي حد يقدر يستخدمه.",
        parse_mode=ParseMode.HTML,
        reply_markup=_admin_panel(),
    )


async def private_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    _state["mode"] = "private"
    _save_state()
    await update.effective_message.reply_text(
        "🔒 تمام — البوت بقى <b>خاص</b>: أنت بس + اللي تضيفهم بـ /allow.",
        parse_mode=ParseMode.HTML,
        reply_markup=_admin_panel(),
    )


def _target_id(update: Update) -> int | None:
    msg = update.effective_message
    args = update.effective_message.text.split()[1:] if msg and msg.text else []
    if args and args[0].lstrip("-").isdigit():
        return int(args[0])
    if msg and msg.reply_to_message and msg.reply_to_message.from_user:
        return msg.reply_to_message.from_user.id
    return None


async def allow_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    uid = _target_id(update)
    if uid is None:
        await update.effective_message.reply_text(
            "اكتب: /allow 123456789 — أو اعمل reply على رسالة الشخص واكتب /allow"
        )
        return
    _state["allowed"].add(uid)
    _save_state()
    await update.effective_message.reply_text(f"✅ اتضاف: <code>{uid}</code>", parse_mode=ParseMode.HTML)


async def deny_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    uid = _target_id(update)
    if uid is None:
        await update.effective_message.reply_text(
            "اكتب: /deny 123456789 — أو اعمل reply على رسالة الشخص واكتب /deny"
        )
        return
    _state["allowed"].discard(uid)
    _save_state()
    await update.effective_message.reply_text(f"🚫 اتشال: <code>{uid}</code>", parse_mode=ParseMode.HTML)


async def users_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    lines = [f"• <code>{u}</code>" for u in sorted(_state["allowed"])] or ["(مفيش حد متضاف)"]
    await update.effective_message.reply_text(
        "👥 <b>المسموح ليهم في الوضع الخاص</b>\n" + "\n".join(lines),
        parse_mode=ParseMode.HTML,
    )


async def broadcast(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _admin_only(update):
        return
    msg = update.effective_message
    text = " ".join(context.args or []).strip()
    if not text:
        await msg.reply_text("اكتب: /broadcast نص الرسالة")
        return
    targets = [u for u in _state["users"] if u != update.effective_user.id]
    if not targets:
        await msg.reply_text("مفيش مستخدمين لسه.")
        return
    sent, failed = 0, 0
    for uid in targets:
        try:
            await context.bot.send_message(uid, text)
            sent += 1
        except Exception:  # noqa: BLE001
            failed += 1
        await asyncio.sleep(0.05)
    await msg.reply_text(f"📣 وصلت لـ {sent} — فشل {failed}")


async def on_admin_cb(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not query or not user or not _is_admin(user.id):
        if query:
            await query.answer("الأزرار دي للأدمن بس", show_alert=True)
        return
    await query.answer()
    data = query.data or ""
    if data == "mode:public":
        _state["mode"] = "public"
        _save_state()
        await query.edit_message_text(
            "👑 <b>لوحة تحكم البوت</b>\n\n🌐 <b>الوضع:</b> عام — أي حد يقدر يستخدم البوت",
            parse_mode=ParseMode.HTML,
            reply_markup=_admin_panel(),
        )
    elif data == "mode:private":
        _state["mode"] = "private"
        _save_state()
        await query.edit_message_text(
            "👑 <b>لوحة تحكم البوت</b>\n\n"
            f"🔒 <b>الوضع:</b> خاص — المسموح ليهم {len(_state['allowed'])} مستخدم غير الأدمن",
            parse_mode=ParseMode.HTML,
            reply_markup=_admin_panel(),
        )
    elif data == "adm:stats":
        await query.edit_message_text(
            "📊 <b>إحصائيات</b>\n"
            f"{_mode_line()}\n"
            f"ملفات: {_stats['files']}\n"
            f"نصوص: {_stats['texts']}\n"
            f"فشل: {_stats['fails']}\n"
            f"مستخدمين: {len(_state['users'])}",
            parse_mode=ParseMode.HTML,
            reply_markup=_admin_panel(),
        )
    elif data == "adm:bc_info":
        await query.edit_message_text(
            "📣 <b>رسالة جماعية</b>\n\nاكتب: <code>/broadcast نص الرسالة</code>",
            parse_mode=ParseMode.HTML,
            reply_markup=_admin_panel(),
        )


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    log.exception("update error", exc_info=context.error)


def main() -> None:
    if not BOT_TOKEN:
        print("لازم تحط التوكن:  export BOT_TOKEN=123456:ABC-DEF", file=sys.stderr)
        sys.exit(2)

    app = Application.builder().token(BOT_TOKEN).concurrent_updates(True).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("stats", stats))
    app.add_handler(CommandHandler("panel", panel))
    app.add_handler(CommandHandler("public", public_cmd))
    app.add_handler(CommandHandler("private", private_cmd))
    app.add_handler(CommandHandler("allow", allow_cmd))
    app.add_handler(CommandHandler("deny", deny_cmd))
    app.add_handler(CommandHandler("users", users_cmd))
    app.add_handler(CommandHandler("broadcast", broadcast))
    app.add_handler(CallbackQueryHandler(on_admin_cb, pattern="^(mode:|adm:)"))
    app.add_handler(CallbackQueryHandler(on_help_button, pattern="^help$"))
    app.add_handler(MessageHandler(filters.Document.ALL, on_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)

    log.info("bot started")
    app.run_polling(allowed_updates=["message", "callback_query"], drop_pending_updates=True)


if __name__ == "__main__":
    main()
