# اسکنر ساعتی کانفیگ ایران + دکمه تلگرام

این پروژه هر **یک ساعت** روی GitHub Actions اجرا می‌شود؛ نه روی سیستم تو و
نه روی سرور Muse. کانفیگ‌ها از منابع موجود جمع می‌شوند، سالم‌بودن تونل
تست می‌شود، فینالیست‌ها از پروب‌های داخل ایران تست می‌گیرند و سرعت
دانلودشان از داخل تونل اندازه‌گیری می‌شود.

معیار انتخاب دیگر **Muse نیست**:

1. اول نشانه وصل‌شدن از ایران؛ اینترنت خونگی ایران بالاتر از سرور
   دیتاسنتری داخل ایران است.
2. بعد سرعت دانلود اندازه‌گیری‌شده از داخل تونل.
3. بعد پینگ تونل و امتیاز منبع/ترنسپورت مناسب ایران.

تست endpointهای Muse و فیلتر کشور مجاز Muse از مسیر انتخاب حذف شده‌اند.
کشور خروجی و دیتاسنتری‌بودن IP فقط برای اطلاعات نگه داشته می‌شود و
رتبه را تعیین نمی‌کند.

خروجی اصلی هر اجرا:

- `latest_top10.json` و `latest_top10.txt` در ریشه ریپو؛ حداکثر ۱۰
  کانفیگ برتر با رتبه، لینک، وضعیت ایران، پینگ، سرعت و زمان اسکن.
  انتخاب سخت‌گیرانه است: فقط کانفیگ دارای نشانه مثبت وصل‌شدن از
  ایران و تست سرعت موفق وارد لیست می‌شود. اگر کمتر از ۱۰ کانفیگ
  واجد شرایط باشد، همان تعداد کمتر ذخیره می‌شود و لیست با کانفیگ
  نامشخص/فیلترشده پر نمی‌شود. فقط اگر هیچ کانفیگ واجد شرایطی
  نباشد، گزینه‌های جایگزین با `selection_mode=fallback_unknown`
  و هشدار واضح ذخیره می‌شوند.
  اسم نمایشی هر کانفیگ بر اساس کشور IP خروجی تونل تغییر می‌کند؛
  مثل `🇩🇪 آلمان 1`. رتبه داخل اسم می‌ماند تا کانفیگ‌های هم‌کشور
  بعد از واردکردن در برنامه با هم قاطی نشوند. اگر کشور IP خروجی
  معلوم نباشد، اسم `🏳️ کشور نامشخص` با رتبه است. فقط remark لینک
  عوض می‌شود و سرور، رمز، پورت و پارامترهای اتصال دست نمی‌خورند.
- پیام ساعتی تلگرام فقط تعداد را می‌گوید؛ مثل:
  `✅ اسکن انجام شد / تعداد کانفیگ‌ها: 10`
- دکمه‌های ثابت **«دریافت ۱۰ کانفیگ برتر»** و **«پروکسی»** پایین چت
  تلگرام قرار می‌گیرند. پروکسی‌ها هر ۶ ساعت با cron trigger خود
  Worker از آخرین پیام‌های کانال‌های lazzzyturtle، iMTProto،
  proxy_teIegram و iRoProxy خوانده، با پروب‌های اینترنت خانگی
  ایران (Globalping) تست و در Durable Object ذخیره می‌شوند؛ دکمه
  «پروکسی» لیست ذخیره‌شده را فوری و با سن تست می‌فرستد.
  secret پروکسی هرگز برای API تست ارسال نمی‌شود.
- `state.json` برای حافظه/تشخیص اسکن.
- خروجی‌های کامل در Artifacts همان اجرای GitHub.

## همه منابع اسکن

هر اجرا هر ۴۱ منبع تنظیم‌شده را fetch می‌کند و برای هر منبع در
لاگ GitHub آمار جداگانه می‌نویسد: fetched، بعد از dedup، TCP-alive،
انتخاب‌شده برای تست تونل، working، finalist و top10. در مرحله تست
تونل برای هر منبع سهمیه رزروشده وجود دارد و فینالیست‌ها هم
round-robin بین منابع انتخاب می‌شوند تا لیست‌های بزرگ منابع کوچک
را حذف نکنند. پیام تلگرام همچنان فقط تعداد را می‌گوید.

- منابع ایران/منتخب: CNT-Cafe، Alirewa top100، Alirewa full و
  morpheus-lite.
- کانال‌های تلگرام اصلی، ۵۰ پیام آخر هرکدام: ConfigX2ray،
  SOSkeyNET و IranProxyPlus.
- کانال‌های تلگرام اضافی، ۵۰ پیام آخر هرکدام: v2ray_outlineir،
  free4allVPN، VlessConfig، configV2rayForFree، proxystore11،
  DailyV2RY و foxrayiran.
- ۱۵ اشتراک `PRESET_SOURCES`: zieng2/wl، barry-far Sub1 تا Sub8،
  patterniha/Free-Configs، MahanKenway/Freedom-V2Ray،
  0xRadikal top100، 0xRadikal iran، 0xRadikal verified و
  free-nodes/v2rayfree.
- ۲۰ کانفیگ مستقیم `PRESET_CONFIGS`.
- بقیه `EXTRA_FREE_SOURCES`: Pawdroid، aiboboxx، ermaozi،
  mheidari98، argh94، roosterkid، iboxz، V2RayRoot،
  MohammadBahemmat، ALIILAPRO و peasoft. چهار منبع CNT-Cafe،
  Alirewa top/full و morpheus-lite هم جزو همان ۱۵ منبع اضافی‌اند
  و فقط یک بار fetch می‌شوند.

## دکمه پایین چت چطور کار می‌کند؟

اسکن هر ساعت روی GitHub Actions انجام می‌شود و نتیجه در
`latest_top10.json` و `latest_top10.txt` داخل ریپوی خصوصی ذخیره
می‌شود. پیام ساعتی فقط تعداد کانفیگ‌ها را اعلام می‌کند و دکمه ثابت
**«دریافت ۱۰ کانفیگ برتر»** را پایین چت می‌گذارد.

با زدن دکمه پایین صفحه، تلگرام همان متن را برای ربات می‌فرستد.
Cloudflare Worker آخرین `latest_top10.json` ذخیره‌شده را از ریپوی
خصوصی می‌خواند و همان کانفیگ‌ها را با اسم کشور، وضعیت ایران، پینگ و
سرعت می‌فرستد. **زدن دکمه اسکن جدید شروع نمی‌کند.** فرمان `/start`
هم دکمه پایین صفحه را دوباره نشان می‌دهد. دکمه‌های اینلاین پیام‌های
قدیمی هم بعد از وصل‌شدن webhook پشتیبانی می‌شوند.

> مهم: GitHub Actions نمی‌تواند پیام یا کلیک تلگرام دریافت کند.
> فقط عوض‌کردن فایل‌های GitHub دکمه را فعال نمی‌کند. تا وقتی
> Cloudflare Worker دیپلوی و webhook تلگرام وصل نشده، دکمه دیده
> می‌شود ولی جواب نمی‌گیرد.

## راه‌اندازی GitHub

### ۱) فایل‌ها را در ریپوی خصوصی آپلود/جایگزین کن

ساختار مهم:

```text
.github/workflows/scan.yml
run_scan.py
scanner_core.py
telegram_webhook/worker.js
telegram_webhook/wrangler.toml.example
tests/test_iran_top10.py
tests/test_webhook.mjs
README.md
TRANSFER-GUIDE.md
```

`latest_top10.json` و `latest_top10.txt` بعد از اولین اجرای موفق خودشان
در ریشه ریپو ساخته و کامیت می‌شوند؛ دستی نسازشان.

### ۲) Secretهای GitHub

در ریپو:

**Settings → Secrets and variables → Actions → New repository secret**

| اسم Secret | مقدار |
|---|---|
| `TELEGRAM_BOT_TOKEN` | توکن ربات از BotFather |
| `TELEGRAM_CHAT_ID` | آی‌دی عددی چت تو با ربات |

توکن را در فایل، چت یا README ننویس؛ فقط در GitHub Secrets و بعداً در
Secretهای Cloudflare واردش کن.

### ۳) زمان‌بندی ساعتی و cron-job.org

GitHub اجرای ساعت دقیق (`0 * * * *`) را زیاد عقب می‌اندازد یا حذف
می‌کند، برای همین Workflow در دقیقه‌های ۷، ۲۲، ۳۷ و ۵۲ هر ساعت
تلاش می‌کند و نگهبان داخلی (`--guard-minutes 50`) باعث می‌شود اسکن
و پیام تلگرام عملاً حدود هر ۱ ساعت یک بار انجام شود. dispatch
قدیمی cron-job.org هم با همین نگهبان تکراری نمی‌شود، ولی بهتر است
آن جاب را **غیرفعال** کنی تا اجرای اضافه و مصرف دقیقه Actions
نداشته باشی.

برای اجرای فوری دستی: **Actions → Iran config scan → Run workflow**
و گزینه **force** را فعال کن.

## فعال‌کردن دکمه با داشبورد Cloudflare (روش ساده با گوشی)

پیش‌نیازها:

- حساب رایگان Cloudflare
- توکن ربات از BotFather
- یک GitHub Fine-grained PAT فقط برای همین ریپوی خصوصی و فقط با
  دسترسی **Contents: Read-only**
- برای محدودکردن ربات به افراد مشخص: آی‌دی عددی چت/کاربر آن‌ها؛
  برای استفاده دوستان می‌توانی این دو Variable را خالی بگذاری

توکن‌ها را در چت، فایل یا اسکرین‌شات نفرست؛ فقط در قسمت Secrets
Cloudflare واردشان کن.

### ۱) ساخت Worker

1. وارد داشبورد Cloudflare شو.
2. از منو **Workers & Pages** را باز کن.
3. **Create application → Create Worker** را بزن. در بعضی حساب‌ها
   مسیر **Create → Worker** است.
4. اسم را مثلاً `iran-config-scanner-bot` بگذار و **Deploy** را بزن.
5. بعد از ساخته‌شدن، **Edit code** را باز کن.
6. همه کد پیش‌فرض را پاک کن و تمام محتوای فایل
   `telegram_webhook/worker.js` را paste کن.
7. **Deploy** را بزن.
8. آدرس Worker را نگه دار؛ شبیه این است:
   `https://iran-config-scanner-bot.<subdomain>.workers.dev`

### ۲) واردکردن Variables و Secrets

در صفحه همان Worker برو به:

**Settings → Variables and Secrets → Add**

این Variableهای معمولی را اضافه کن:

| نام | مقدار |
|---|---|
| `GITHUB_OWNER` | نام کاربری مالک ریپو |
| `GITHUB_REPO` | اسم ریپوی خصوصی اسکنر |
| `GITHUB_BRANCH` | `main` |
| `TOP10_PATH` | `latest_top10.json` |
| `ALLOWED_CHAT_IDS` | خالی برای استفاده دوستان، یا آی‌دی‌ها با کاما |
| `ALLOWED_USER_IDS` | خالی برای استفاده دوستان، یا آی‌دی‌ها با کاما |

بعد این سه مورد را با نوع **Secret** اضافه کن:

| نام Secret | مقدار |
|---|---|
| `TELEGRAM_BOT_TOKEN` | توکن ربات از BotFather |
| `GITHUB_TOKEN` | Fine-grained PAT با دسترسی Contents: Read-only برای فقط همین ریپو |
| `TELEGRAM_WEBHOOK_SECRET` | یک رشته تصادفی طولانی که خودت می‌سازی |

برای ساخت PAT در GitHub:

**Settings → Developer settings → Personal access tokens →
Fine-grained tokens → Generate new token**

فقط همین ریپو را انتخاب کن و در Repository permissions مقدار
**Contents** را روی **Read-only** بگذار. دسترسی نوشتن لازم نیست.

بعد از افزودن Variables/Secrets، اگر Cloudflare دکمه **Deploy**
نشان داد، دوباره Deploy کن.

### دسترسی صاحب ربات و دوستان

پیام ساعتی فقط برای صاحب ربات ارسال می‌شود، چون GitHub آن را فقط
به `TELEGRAM_CHAT_ID` در GitHub Secrets می‌فرستد. برای اینکه
دوستان هم بتوانند `/start` بزنند و از دکمه پایین صفحه استفاده
کنند، در Cloudflare هر دو Variable زیر را حذف یا خالی کن:

```text
ALLOWED_CHAT_IDS =
ALLOWED_USER_IDS =
```

در این حالت هر کسی که ربات را باز کند می‌تواند آخرین لیست را
بگیرد. اگر فقط دوستان مشخصی مدنظرند، آی‌دی چت/کاربر خودت و آن‌ها
را با کاما در همین دو Variable بگذار. اعتبارسنجی
`TELEGRAM_WEBHOOK_SECRET` همچنان برقرار است.

### ۳) وصل‌کردن webhook تلگرام

یک بار باید به تلگرام بگویی پیام‌های ربات را به Worker بفرستد.
در مرورگر خودت آدرس زیر را با مقدارهای واقعی کامل کن و بازش کن.
این آدرس شامل توکن ربات است؛ برای هیچ‌کس نفرست و از آن اسکرین‌شات نگیر:

```text
https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook?url=<WORKER_URL>&secret_token=<TELEGRAM_WEBHOOK_SECRET>
```

مثال شکل آدرس Worker در قسمت `url` باید کامل و با `https://` باشد.
اگر پاسخ `{"ok":true,...}` دیدی، webhook وصل شده است.

روش خط فرمان هم ممکن است:

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://<YOUR_WORKER>.workers.dev/",
    "secret_token": "<TELEGRAM_WEBHOOK_SECRET>",
    "allowed_updates": ["message", "callback_query"]
  }'
```

### ۴) تست دکمه

1. در تلگرام برای ربات `/start` بفرست.
2. دکمه **«دریافت ۱۰ کانفیگ برتر»** باید پایین صفحه، بالای صفحه‌کلید
   دیده شود.
3. دکمه را بزن؛ Worker باید آخرین لیست ذخیره‌شده در
   `latest_top10.json` را بفرستد، بدون اینکه اسکن جدید اجرا شود.
4. دکمه‌های اینلاین پیام‌های قدیمی هم بعد از وصل‌شدن webhook کار
   می‌کنند.

اگر دکمه جواب نداد، به‌ترتیب این‌ها را چک کن: Worker واقعاً Deploy
شده باشد، هر سه Secret و دو مقدار `GITHUB_OWNER`/`GITHUB_REPO` درست
باشند، پاسخ setWebhook برابر `ok:true` باشد و
اگر ربات فقط برای افراد مشخص تنظیم شده،
`ALLOWED_CHAT_IDS`/`ALLOWED_USER_IDS` آی‌دی تو/دوستان را اشتباه
محدود نکرده باشند؛ برای دسترسی همه، هر دو را خالی کن.

برای حذف webhook در صورت نیاز:

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/deleteWebhook"
```

## تست سرعت و تست ایران

- صلاحیت‌سنجی دسته‌ای است: از حداکثر ۲۴۰ کانفیگ سالم و
  round-robin بین منابع، اول دسته‌های ۳۰تایی تست سرعت می‌گیرند و
  فقط سرعت‌موفق‌ها پروب ایران می‌گیرند. پروب‌ها در دسته‌های
  ۱۵تایی انجام می‌شوند و تا رسیدن به ۱۰ کانفیگ واجد شرایط،
  دسته بعدی ادامه پیدا می‌کند؛ سقف هر اجرا ۶۰ تست دیتاسنتر ایران
  و ۶۰ تست Globalping است و با رسیدن به ۱۰ یا پاسخ 429 زودتر
  متوقف می‌شود. شواهد یک `host:port` برای کانفیگ‌های هم‌سرور
  دوباره استفاده می‌شود. شکست سرعت برای نامزدهای امیدوارکننده
  یک بار با دانلود کوچک‌تر ۲۵۶KB دوباره تست می‌شود.
- لاگ و funnel تعداد qualified، دسته‌ها، تست‌های ایران/سرعت و
  دلیل حذف‌ها (`iran_unknown`، `iran_unreachable`،
  `speed_failed` و...) را ثبت می‌کند؛ پیام تلگرام همچنان فقط
  تعداد نهایی را می‌گوید.
- تست ایران با check-host.net از نودهای دیتاسنتری داخل ایران و با
  Globalping از پروب‌های خونگی/اداری ایران انجام می‌شود. ارائه‌دهنده
  سوم check-host.one (API مستند، بدون کلید، سقف حدود ۲۰۰ چک در روز)
  با بودجه کوچک ۸ چک در هر اجرا کاندیداهایی را که دو ارائه‌دهنده اول
  ضعیف/نامشخص گذاشته‌اند نجات می‌دهد؛ فقط host:port ارسال می‌شود.
  این‌ها نشانه قوی‌اند، ولی تضمین نمی‌کنند از ISP و اینترنت خانه تو
  هم وصل شود.
- کانفیگ‌های UDP مثل Hysteria2 با پروب TCP ایران سنجیده نمی‌شوند و
  وضعیتشان `unknown` می‌ماند؛ سرعتشان اندازه‌گیری می‌شود، اما در
  لیست سخت‌گیرانه بالاتر از کانفیگ TCP تأییدشده از ایران قرار
  نمی‌گیرند و فقط در حالت fallbackِ صفر کانفیگ واجد شرایط ممکن
  است دیده شوند.
- تست سرعت، دانلود محدود حداکثر ۱ مگابایت از
  `speed.cloudflare.com` از داخل همان تونل و از سرور GitHub است.
  عدد Mbps واقعیِ اندازه‌گیری‌شده است، اما سرعت اینترنت خانه تو نیست.
- اگر تست سرعت شکست بخورد، `speed_mbps` خالی/`null` می‌ماند و عدد
  ساختگی نوشته نمی‌شود.

## دقیقه‌های GitHub

اسکن ساعتی یعنی حدود ۲۴ اجرا در روز و حدود ۷۲۰ اجرا در ماه. در ریپوی
خصوصی رایگان، سقف معمول ۲۰۰۰ دقیقه در ماه است؛ اگر هر اجرا میانگین
بیش از حدود ۲٫۷ دقیقه طول بکشد، سقف ماهانه تمام می‌شود. مدت واقعی را
در تب Actions ببین. ریپوی عمومی دقیقه بیشتری دارد، ولی لاگ و
`latest_top10.json` عمومی می‌شوند؛ برای کانفیگ و حریم خصوصی، ریپوی
خصوصی انتخاب امن‌تری است.

## تست‌های محلی

این تست‌ها اسکن زنده انجام نمی‌دهند و کانفیگ واقعی تست نمی‌کنند:

```bash
python3 -m unittest discover -s tests -v
node --check telegram_webhook/worker.js
node tests/test_webhook.mjs
python3 -m py_compile run_scan.py scanner_core.py
```

## امنیت

- کانفیگ‌های رایگان از سرورهای ناشناس رد می‌شوند؛ صاحب سرور می‌تواند
  متادیتای ترافیک را ببیند. برای بانک و ورودهای حساس استفاده نکن.
- `latest_top10.json` لینک کامل کانفیگ دارد؛ ریپو را خصوصی نگه دار.
- PAT گیت‌هاب Worker فقط خواندن Contents همان یک ریپو را داشته باشد.
- اگر توکن ربات لو رفت، در BotFather با `/revoke` باطلش کن و مقدار جدید
  را در GitHub Secrets و Cloudflare Secrets عوض کن.


## 2026-12-26 strong Iran evidence update

Field test showed 0/10 configs worked on the user's ISP when most
had only 1/2 Iran TCP probe successes and 8/10 were VLESS Reality
TCP. Qualification now requires majority Iran eyeball evidence
(e.g. 3/5) or >=2 eyeball TCP successes plus majority Iran TLS/SNI
handshake success (Globalping HTTPS measurement, host/port/SNI
only). Reality TCP is capped at 4 of the top 10 when alternatives
exist; TLS WS/gRPC/HTTPUpgrade/XHTTP and Trojan rank ahead.

Known-good configs on the user's ISP are plain TCP+TLS (not
Reality): domain with matching SNI on 443, and bare IP with no SNI
on a high port. A 2026-12-26 list of 9 (mostly WS/TLS, 2 gRPC
Reality) had only the plain TCP+TLS entry working, so plain
TCP+TLS now ranks first, reserves up to 60% of the finalist pool,
WS/gRPC are demoted to diversity fill, and the shown list caps
Reality at 2, WS-family at 3, gRPC at 2, TLS transports at 4, and
any transport+security+host-type+port-class bucket at 4 when
alternatives exist.

## 2026-12-26 plain-dominance + countries update

Latest list evidence: only 2/10 were true known-good plain shapes
(1 domain/SNI-match, 1 IP/no-SNI); the rest were plain-TLS
lookalikes (mismatched/absent SNI, VMess) or WS, and 1/10 worked.
Now "plain" means ONLY domain+SNI-match or IP+no-SNI plain TCP/TLS
(VLESS/Trojan, any port, fp=chrome bonus, ALPN h2 bonus).
Qualified list caps total non-plain (Reality/WS/gRPC/lookalikes)
at 2, fill-only. Qualification pool expanded to 600, plain-first,
round-robin across all 41 sources and exit countries, deduped by
server host:port, and batches continue until 8 plain + 10 total
qualified and country coverage (≥3 plain qualified in ≥6 target
countries) or probe/time budget ends. Ranking within plain uses
Iran evidence strength (eyeball majority ratio + TLS handshake;
TLS tested-and-never-ok disqualifies). Source success learning:
aggregate shown-plain counts per source in state.json give a
bounded ranking bonus.

Country selection: `latest_by_country.json` (also embedded in
`latest_top10.json`) stores up to 10 strictly-qualified configs
each for US, GB, DE, FR, FI, NL, CA, SE, CH, TR by exit-IP
country, same criteria, never padded. Bot «کشورها» button shows
countries with counts; tapping returns stored configs instantly.
Friends can use it (same allowlist rules).

Proxies: lazzzyturtle weighted 3x in candidates + ranking bonus,
other channels reserved best-of-each. Confirmation is now 5 Iran
eyeball probes with majority (≥3) plus a second-round 5-probe
retest of top candidates; latency tiebreak. Still precomputed
every 6h in Durable Object, button instant.

Bot feedback: ✅ کار کرد / ❌ کار نکرد inline buttons under each
config (aggregate by pattern) and proxy (aggregate by channel),
stored as counts only in the Durable Object. `/status` shows last
scan count/time, proxy list age/count, and feedback totals.
Hourly Telegram message remains count-only.

## 2026-12-26 rolling-pool quantity fix

Scan gave 3 configs (1 plain + 2 non-plain cap) despite 16 qualified:
plain working configs are scarce (3 in pool) and the hard non-plain
cap truncated the list. Now plain ranks first, SS/TLS-TCP then
WS/gRPC+TLS SNI-match fill to a full 10, Reality last (cap 2).
Qualified configs persist in a rolling pool inside state.json
(36h TTL, retested each run, evidence cached 12h) so top10 and
country lists accumulate across scans. Sources expanded to 64
(barry-far Sub9-17, MahanKenway trojan/vless/ss, 0xRadikal trojan +
per-country files); Telegram channels read 100 messages. Optional
GLOBALPING_TOKEN secret raises Globalping budget 70 -> 120.

## 2026-12-26 top-50 + speed pool + self-test upgrade

Latest field result: 7 configs, 4 pinged, speeds low; bot self-test
only 1 pinged. Changes: 13 verified Iranian Telegram channels added
(MTproxy22_v2ray, FarazV2ray, FreakConfig, axproxy, meliproxyy,
surfboardv2ray, oneclickvpnkeys, CAA_V2ray, persianvpnhub,
mtproxy_lists, VPNBaz, free1_vpn, V2ray1_Ng; 23 TG channels, 96
sources total), Telegram configs prioritized (source bonus + 40%
speed-pool quota), foreign speed ranks strongly among plain TLS,
very slow (<0.5 Mbps) dropped when alternatives exist.
Scanner writes latest_speed_pool.json (up to 500 speed-passed,
plain/Telegram first, stable id + iran_qualified) and embeds it in
latest_top10.json as speed_pool (workflow commit list unchanged).
Bot: «۵۰ کانفیگ» sends up to 50 (Iran-qualified first, then
speed-passed labeled); «تست از اینترنت من» pretty RTL page pings
the whole speed pool (host/port only, no credentials) from the
user's Iran internet with progress + live sorted results, results
stored per hashed user id in Durable Object; «۵۰ تای برتر اینترنت
من» sends his 50 lowest-ping configs, each with «ارسال تکی» button.

## 2026-12-26 source expansion (92 subs + 33 Telegram channels)

Fetch-verified (HTTP 200, decoded/parsed, counts only) and added
20 subscription sources: CAA-Family iran-verified (457) + all
(2839), lagzian SS-Collector tested-all (226), itsyebekhe PSG mix
(292), MhdiTaheri mix (1820), MatinGhanbari super (200) + all
(3957, 356 plain-shape), mohammadaz2 (282), Kolandone lite (40),
vorz1k supreme 1-3 (89+85+64), morpheusadam verified (460) /
verified-iran (62) / top (30) / iran (2645), Surfboard TGParse
mixed (7616), miladtahanian (282), taheri79 mix (151), kort0881
clean trojan (2161, 733 plain-shape). Curated/tested lists get
priority 2-3 + source bonus so their copy wins dedup over
big-aggregator copies; big aggregators stay priority 4-5.
Added 10 Telegram channels verified via t.me/s latest-150 fetch:
prrofile_purple (742 configs), VmessProtocol (381), v2rayngvpn
(178), configV2rayNG (174), PrivateVPNs (142), DirectVPN (142),
abc_vpn_configs (116), CNTCafe (69), EliV2ray (60), freeland8
(34). Totals: 126 sources (92 subscription URLs + 33 Telegram
channels + 1 direct), no duplicate URLs/channels (test-enforced).
Fetch deadline unchanged at 90s; FETCH_WORKERS 32 -> 48 so the
extra sources fit inside it. Rejected after fetch-check: 404s
(yebekhe mix, lagzian IranConfigCollector), 0-config
(ndsphonemy), oversized aggregators (Leon406 21k, mirrorrepomagic
30k, Argh94 13.5k), stale youfoundamin, and Telegram channels
with 0-13 configs in 150 messages or disabled preview.

## 2026-12-26 loop-repeat QA (126 sources, no live scan)

Mocked fetch-timing simulation (126 sources, 48 workers, FIFO):
typical GitHub-runner latencies finish in ~13s, slow ~22s, bad
~38s, very bad ~63s (p90 ~73s); even every subscription timing
out at 10s with every Telegram channel taking 8 pages x 8s
finishes in ~70s. So the 90s fetch deadline with 48 workers is
realistic PROVIDED each fetch is total-time bounded -- it was
not: socket timeouts are per-recv, so a slow-drip subscription
body (up to 128MB) or Telegram page (16MB) could run far past
the deadline in a background thread and hang interpreter exit.
Fixed: `core.read_bounded` total-deadline chunked reads,
per-subscription 20s total budget capped by the fetch deadline,
Telegram pages bounded by the fetch deadline. Fetch queue now
submits in priority order (curated expansion sources are
priority 2-3 but sat at the end of the source list). Stage
budgets: fetch 90s, geo to +180s (was +210), TCP to +300s,
tunnel to +540s, speed/deep/save in the last 120s (speed batch
caps 30s/15s retry so deep phase is not starved; untested speed
is "skipped", not "failed"). Top-10 alive selection is now
plain-tier before freshness (previous plain beats fresh SS) and
dedupes host:port + exit IP with quantity backfill. Catalog
embed verified synthetic 90k/100 countries: 30,000 embedded
(300/country, flags/types aligned), latest_top10.json ~6.0MB,
catalog build ~4.7s + write ~0.9s. SCAN_VERSION bumped to
2026-12-26-sources-126-qa. Python tests: 88 passed. Not pushed
or deployed.


## 2026-12-26 proxy quantity/reliability fix (qa3)

Field: only 2 proxies live, tested 36 / passing 2 / unavailable 31.
Root cause: Globalping counts one test per probe (250/hour unauth
per IP, 500 with a free account token), but the Worker asked for
5 probes x up to 60 candidates + retries + 5-probe retest + TLS
(~500 tests), in waves of 10 concurrent measurements against the
scarce Iran eyeball pool, and required >=3 successes so a 2-probe
answer could never pass. Now: 3 probes/measurement with 2/3 (or
2/2) majority, waves of 6, hard budget 210 tests/refresh (420 with
optional `GLOBALPING_TOKEN` Worker secret), eyeball->any-Iran scope
switch when the eyeball pool is dry, poll failures no longer discard
measurements, create-429 stops spending, and aggregate diagnostics
(no_probes/rate_limited/http_*/timeout, per-channel candidate
counts, probe spent/budget) in `/status.json`. Candidates: 8
channels (added telmtproto, Myporoxy, mtp_roto, ProxyMTProto_tel;
lazzzyturtle weight 6, iMTProto/iRoProxy 2, others 1), deeper
paging (lazzzyturtle 5 pages), telegram.me mirror fallback,
endpoint (server:port) dedup keeping ee>dd>plain secrets, secret
format validation, per-host caps, and stored winners re-probed as
candidates. A refresh never shrinks the list: fresh winners first,
carried-over previous proxies (<=48h, marked) fill back to the
previous count, enforced atomically in the Durable Object. Cron is
hourly but adaptive: full lists <5.5h are skipped, thin lists retry
next hour; a thin stored list also background-refreshes on button
press after 1h. Not deployed by this change; deploy needs the new
hourly cron in wrangler.toml (see wrangler.toml.example).
