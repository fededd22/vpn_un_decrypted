# 🔓 بوت فك تشفير إعدادات VPN (تيليجرام · بايثون)

بوت بيفك ملفات إعدادات أشهر تطبيقات الأنفاق ويطلّعلك السيرفر واليوزر والباسورد والبايلود جاهزين.

## الصيغ المدعومة

| التطبيق | الصيغة | الحالة |
|---|---|---|
| HTTP Injector | `.ehi` | ✅ فك كامل (بما فيها القفل المتقدّم Argon2id) |
| HTTP Custom | `.hc` | ✅ الحاوية القديمة (build 810) · الحديثة استخراج عام |
| SSH Custom | `.ssc` | ✅ الثلاث طبقات |
| NetMod | `.nm` / `nm-xxx://` | ✅ AES-ECB |
| Dark Tunnel | `.dark` / `darktunnel://` | ✅ القفل المشفّر AES-CFB + msgpack |
| أي ملف تاني | نص/قائمة | ✅ استخراج عام (SSH · روابط · socks/ip:port · payload) |

## التشغيل في 3 خطوات

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
BOT_TOKEN=123456:ABC-DEF python bot.py
```

أو بضغطة واحدة (يثبّت ويجهّز خدمة systemd تشتغل 24/7):

```bash
bash install.sh
```

## من وين أجيب التوكن

1. افتح [@BotFather](https://t.me/BotFather) في تيليجرام
2. ابعت `/newbot` → اختار اسم ويوزر
3. خد التوكن اللي هيبعتلك وحطه في `BOT_TOKEN`

## طريقة الاستخدام

- ابعت الملف مباشرة للبوت (`.ehi` `.hc` `.ssc` `.nm` `.dark` أو أي ملف)
- أو الصق الرابط المشفّر (`nm-trojan://…` / `darktunnel://…` / `ssc://…`)
- البوت يرد عليك بالملخّص + ملف JSON كامل

## من غير بوت (سطر أوامر)

```bash
python -m vpnunpack.cli ملف.ehi
python -m vpnunpack.cli --link "nm-vless://..."
python -m vpnunpack.cli ملف.hc --json
```

## اختبار التحقّق الذاتي

```bash
python selftest.py
```

بيبني ملفات مشفّرة بنفس الخوارزميات ويتأكد إن المحرّك يفكّها صح. لازم يطلع كله ✅.

## متغيّرات البيئة

| المتغيّر | المعنى | الافتراضي |
|---|---|---|
| `BOT_TOKEN` | توكن البوت (إلزامي) | — |
| `ADMIN_IDS` | آيدي الأدمن بأمر `/stats` | فاضي |
| `MAX_FILE_MB` | أقصى حجم ملف | 8 |
| `RATE_LIMIT_FILES` | عدد الملفات المسموح بها لكل مستخدم | 12 |
| `RATE_LIMIT_WINDOW` | النافذة الزمنية بالثواني | 300 |
| `CHANNEL_URL` | رابط يظهر في زر القائمة | — |

## ملاحظات مهمّة

- الخوارزميات مأخوذة من تحليل ثنائيات التطبيقات (ثوابت المفاتيح، ترتيب الطبقات، تفاصيل الحقول).
- بعض النسخ الحديثة من HTTP Custom (v4/v5/n19) بتستخدم مفاتيح أصليّة داخل مكتبة التطبيق نفسها — البوت بيعمل استخراج عام منها (سيرفرات/روابط/payload) وبقولك إنها نسخة حديثة.
- الملفات مش بتتخزّن على السيرفر بعد الفك.
- استخدمه على إعداداتك أنت، ومسؤوليتك الكاملة عن أي استخدام.

## هيكل المشروع

```
vpn-unpacker/
├── bot.py                  ← بوت تيليجرام
├── selftest.py             ← اختبارات تحقّق
├── requirements.txt
├── install.sh              ← تثبيت + systemd
└── vpnunpack/
    ├── engine.py           ← اكتشاف الصيغة والتوجيه
    ├── crypto_utils.py     ← AES · ChaCha20 · XChaCha20 · Poly1305 · XXTEA
    ├── ehi.py              ← HTTP Injector
    ├── hc.py               ← HTTP Custom
    ├── ssc.py              ← SSH Custom
    ├── netmod.py           ← NetMod
    ├── dark.py             ← Dark Tunnel (+ msgpack)
    ├── generic.py          ← استخراج عام
    ├── report.py           ← صياغة الملخّص العربي
    └── cli.py              ← تشغيل من سطر الأوامر
```
