#!/usr/bin/env bash
# تثبيت بوت فك التشفير على سيرفر لينكس + تشغيله 24/7 عبر systemd
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
SERVICE_NAME="${SERVICE_NAME:-vpnunpack-bot}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "==> المجلد: $APP_DIR"

if [ ! -d "$APP_DIR/.venv" ]; then
  echo "==> بجهّز بيئة بايثون"
  "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
fi

# shellcheck disable=SC1091
source "$APP_DIR/.venv/bin/activate"
python -m pip install --quiet --upgrade pip
pip install --quiet -r "$APP_DIR/requirements.txt"

echo "==> اختبار تحقّق سريع"
python "$APP_DIR/selftest.py" >/dev/null && echo "    الاختبارات تمام ✅"

if [ -z "${BOT_TOKEN:-}" ]; then
  read -r -p "حط توكن البوت (من @BotFather): " BOT_TOKEN
fi

if [ -z "${BOT_TOKEN:-}" ]; then
  echo "من غير توكن مش هيشتغل. شغّل السكربت تاني وحط التوكن." >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  echo "==> بثبّت خدمة systemd: $SERVICE_NAME"
  cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=VPN config unpacker Telegram bot
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
Environment=BOT_TOKEN=$BOT_TOKEN
Environment=ADMIN_IDS=${ADMIN_IDS:-}
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/bot.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$SERVICE_NAME"
  echo "==> شغّال: systemctl status $SERVICE_NAME   |   اللوج: journalctl -u $SERVICE_NAME -f"
else
  echo "==> مش روت أو مفيش systemd — بشغّل في المقدّمة (اقفله بـ Ctrl+C)"
  cd "$APP_DIR"
  BOT_TOKEN="$BOT_TOKEN" exec python bot.py
fi
