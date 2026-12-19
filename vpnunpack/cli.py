"""استخدام من سطر الأوامر (بدون بوت) — مفيد للاختبار السريع.

    python -m vpnunpack.cli ملف.ehi
    python -m vpnunpack.cli --link "nm-trojan://..."
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import analyze
from .report import build_summary, to_plain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="فك تشفير إعدادات تطبيقات VPN")
    parser.add_argument("file", nargs="?", help="مسار الملف")
    parser.add_argument("--link", help="رابط/نص مشفّر (nm-..., darktunnel://, ssc://)")
    parser.add_argument("--json", action="store_true", help="طباعة JSON كامل")
    args = parser.parse_args(argv)

    if not args.file and not args.link:
        parser.print_help()
        return 2

    if args.link:
        data = args.link.encode()
        name = ""
    else:
        path = Path(args.file)
        if not path.is_file():
            print(f"الملف غير موجود: {path}", file=sys.stderr)
            return 2
        data = path.read_bytes()
        name = path.name

    analysis = analyze(data, name)
    summary = build_summary(analysis)
    if args.json:
        print(analysis["json_text"] or json.dumps(analysis["findings"], ensure_ascii=False, indent=2))
        return 0 if analysis["ok"] else 1

    print(to_plain(analysis, summary))
    if not analysis["ok"] and analysis["attempts"]:
        print("\nملاحظات:")
        for attempt in analysis["attempts"]:
            print(f"  - {attempt['format']}: {attempt['error']}")
    return 0 if analysis["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
