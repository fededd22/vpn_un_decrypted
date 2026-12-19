"""محرّك فك تشفير إعدادات تطبيقات VPN/الأنفاق."""
from __future__ import annotations

from .engine import analyze, detect
from .report import build_summary, to_plain, to_telegram_html

__all__ = ["analyze", "detect", "build_summary", "to_plain", "to_telegram_html"]
__version__ = "1.0.0"
