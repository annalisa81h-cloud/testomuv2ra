# اسکنر کانفیگ ایران + ربات تلگرام

این پروژه روی GitHub Actions اجرا می‌شود؛ نه روی سیستم تو و نه روی
سرور Muse. Workflow در دقیقه‌های ۷، ۲۲، ۳۷ و ۵۲ هر ساعت تلاش
می‌کند، ولی نگهبان داخلی اسکن را عملاً **روزانه** می‌کند: اگر اسکن
نسخه فعلی (`SCAN_VERSION`) کمتر از حدود ۲۰ ساعت پیش تمام شده باشد،
اجرای زمان‌بندی‌شده رد می‌شود. اجرای دستی از Actions همیشه اجرا
می‌شود و تغییر `SCAN_VERSION` هم نگهبان را دور می‌زند.

کانفیگ‌ها از ۱۲۶ منبع جمع و dedup می‌شوند، برای همه کاتالوگ کامل
بر اساس کشور/نوع ساخته می‌شود، زنده‌بودن تونل (از سرور GitHub) تست
می‌شود و برای نامزدهای برتر سرعت دانلود و تست پایداری/YouTube از
داخل تونل اندازه‌گیری می‌شود.

معیار انتخاب فعلی **پروب ایران در اسکن نیست** (در `main` هر چهار
بودجه پروب ایران صفر است؛ کد Globalping/check-host/check-host.one
در پروژه هست ولی خاموش است):

1. زنده‌بودن تونل؛ شکل plain TCP+TLS اول (دامنه با SNI هم‌نام، بعد
   IP بدون SNI)، بقیه بعد از آن.
2. کیفیت اندازه‌گیری‌شده اسکنر: سرعت پایدار، YouTube/HTTPS و
   تأخیر واقعی؛ بعد سرعت کوتاه و پینگ تونل.
3. شواهد واقعی ایران از **تست از اینترنت من** در ربات می‌آید:
   مرورگر خود کاربر فقط `host:port` را تست می‌کند و کانفیگ‌های
   قبول‌شده همان کاربر جدا ذخیره می‌شوند.

تست endpointهای Muse و فیلتر کشور مجاز Muse در انتخاب نیست.
کشور خروجی فقط برای اسم/دسته‌بندی است.

خروجی اصلی هر اجرا:

- `latest_top10.json` و `latest_top10.txt` در ریشه ریپو؛ حداکثر ۱۰
  کانفیگ برتر زنده، plain اول. اسم نمایشی بر اساس کشور IP خروجی
  تونل است؛ مثل `🇩🇪 آلمان 1`. فقط remark لینک عوض می‌شود و سرور،
  رمز، پورت و پارامترهای اتصال دست نمی‌خورند.
- `latest_by_country.json`: کاتالوگ کامل همه کانفیگ‌های dedup‌شده
  بر اساس کشور/نوع (زنده‌ها اول، بقیه با برچسب تست‌نشده/TCP).
  نسخه جاسازی‌شده در `latest_top10.json` سقف ۳۰۰ کانفیگ برای هر
  کشور دارد.
- `subs/`: فایل‌های اشتراک GitHub (همه/زنده/کشور/نوع/کشور-نوع،
  با و بدون پسوند `.txt` و `subs/index.json` شمارشی). نوشتن ساب
  ضدکوچک‌شدن است: افت شدید نسبت به فایل قبلی، ساب قبلی را نگه
  می‌دارد مگر اجرای اجباری باشد.
- پیام تلگرام بعد از اسکن فقط آمار مرحله‌ها را می‌گوید (منابع،
  dedup، کاتالوگ، زنده، سرعت و ساب)؛ خود کانفیگ‌ها پشت دکمه‌اند.
- دکمه‌های ثابت پایین چت: **تست از اینترنت من**، **دریافت ۱۰
  کانفیگ برتر**، **۵۰ کانفیگ**، **۵۰ تای برتر اینترنت من**،
  **پروکسی**، **کشورها** و **نوع کانفیگ**. زدن دکمه اسکن جدید
  شروع نمی‌کند؛ Worker آخرین فایل ذخیره‌شده را می‌خواند.
- پروکسی‌ها جدا از اسکن‌اند: cron ساعتی Worker از ۱۳ کانال
  تلگرام می‌خواند، با پروب‌های ایران Globalping تست می‌کند و در
  Durable Object ذخیره می‌کند؛ لیست کامل و تازه (<۵٫۵ ساعت) رد
  می‌شود و لیست نازک ساعت بعد دوباره تلاش می‌کند. secret پروکسی
  هرگز برای API تست ارسال نمی‌شود؛ فقط `server:port` و برای
  fake-TLS همان SNI عمومی.
- `state.json` برای حافظه/تشخیص اسکن (pool چرخان ۷۲ ساعته،
  شواهد کش‌شده و سلامت منابع).
- خروجی‌های کامل در Artifacts همان اجرای GitHub (۳ روز).

## همه منابع اسکن

هر اجرا هر ۱۲۶ منبع تنظیم‌شده را fetch می‌کند: ۹۲ اشتراک
(۱۵ `PRESET_SOURCES` + ۷۷ `EXTRA_FREE_SOURCES`)، ۳۳ کانال تلگرام
(۳ اصلی با ۱۵۰ پیام آخر، ۳۰ اضافی با ۱۰۰ پیام آخر) و ۱ منبع
کانفیگ مستقیم (`PRESET_CONFIGS`، ۲۰ کانفیگ). برای هر منبع در لاگ
و funnel آمار جداگانه ثبت می‌شود (fetched، dedup، TCP-alive،
انتخاب‌شده برای تونل، working، finalist، top10 و سلامت
`ok/partial/empty/failed/deadline`) و در مرحله تونل برای هر منبع
سهمیه رزروشده هست تا لیست‌های بزرگ منابع کوچک را حذف نکنند.
مهلت fetch ‏۹۰ ثانیه با ۴۸ worker است؛ هر اشتراک سقف مجموع
۲۰ ثانیه دارد.

## دکمه پایین چت چطور کار می‌کند؟

اسکن روی GitHub Actions انجام می‌شود و نتیجه در فایل‌های ریپوی
خصوصی ذخیره می‌شود. با زدن دکمه پایین صفحه، تلگرام همان متن را
برای ربات می‌فرستد و Cloudflare Worker آخرین لیست ذخیره‌شده را
از ریپوی خصوصی می‌خواند و می‌فرستد. **زدن دکمه اسکن جدید شروع
نمی‌کند.** فرمان `/start` هم دکمه‌ها را دوباره نشان می‌دهد و
دکمه‌های اینلاین پیام‌های قدیمی هم پشتیبانی می‌شوند.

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
docs/test.html
tests/test_iran_top10.py
tests/test_webhook.mjs
README.md
TRANSFER-GUIDE.md
```

`latest_top10.json`، `latest_top10.txt`، `latest_by_country.json`
و `subs/` بعد از اولین اجرای موفق خودشان ساخته و کامیت می‌شوند؛
دستی نسازشان.

### ۲) Secretهای GitHub

در ریپو:

**Settings → Secrets and variables → Actions → New repository secret**

| اسم Secret | مقدار |
|---|---|
| `TELEGRAM_BOT_TOKEN` | توکن ربات از BotFather |
| `TELEGRAM_CHAT_ID` | آی‌دی عددی چت تو با ربات |

توکن را در فایل، چت یا README ننویس؛ فقط در GitHub Secrets و بعداً در
Secretهای Cloudflare واردش کن. اسکن به `GLOBALPING_TOKEN` نیاز
ندارد و Workflow آن را پاس نمی‌دهد؛ آن Secret اختیاری فقط برای
بودجه پروب پروکسی در Worker است.

### ۳) زمان‌بندی و cron-job.org

GitHub اجرای ساعت دقیق (`0 * * * *`) را زیاد عقب می‌اندازد یا حذف
می‌کند، برای همین Workflow چهار بار در ساعت تلاش می‌کند و نگهبان
داخلی (`--guard-minutes 50`، با کف ۲۰ ساعت در کد) اسکن و پیام را
عملاً روزانه می‌کند. dispatch قدیمی cron-job.org هم با همین
نگهبان تکراری نمی‌شود، ولی بهتر است آن جاب را **غیرفعال** کنی تا
اجرای اضافه و مصرف دقیقه Actions نداشته باشی.

برای اجرای فوری دستی: **Actions → Iran config scan → Run workflow**
(اجرای دستی همیشه اجرا می‌شود و گیت ضدکوچک‌شدن کاتالوگ/ساب را هم
دور می‌زند؛ گزینه **force** قدیمی و بی‌اثر است).

## فعال‌کردن دکمه با داشبورد Cloudflare (روش ساده با گوشی)

پیش‌نیازها:

- حساب رایگان Cloudflare
- توکن ربات از BotFather
- یک GitHub Fine-grained PAT فقط برای همین ریپوی خصوصی و فقط با
  دسترسی **Contents: Read-only**
- برای محدودکردن ربات به افراد مشخص: آی‌دی عددی چت/کاربر آن‌ها؛
  برای استفاده دوستان می‌توانی این دو Variable را خالی بگذاری
- یک Durable Object با binding به اسم `PROXY_STORE` و cron
  ساعتی برای پروکسی (در `wrangler.toml.example` هست؛ با داشبورد
  باید binding و trigger را دستی اضافه کنی)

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

حجم Worker حدود ۲۲۹KB خام و ۶۷KB gzip است؛ خیلی زیر سقف حجم
اسکریپت Cloudflare، و هیچ import خارجی ندارد.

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
| `BY_COUNTRY_PATH` | `latest_by_country.json` |
| `ALLOWED_CHAT_IDS` | خالی برای استفاده دوستان، یا آی‌دی‌ها با کاما |
| `ALLOWED_USER_IDS` | خالی برای استفاده دوستان، یا آی‌دی‌ها با کاما |

اختیاری: `SPEED_POOL_PATH` (پیش‌فرض `latest_speed_pool.json`، با
fallback به pool جاسازی‌شده در `latest_top10.json`)،
`BOT_USERNAME` (فقط اگر اسم ربات عوض شده) و `TEST_PAGE_URL`
(فقط اگر صفحه تست جای دیگری است).

بعد این موردها را با نوع **Secret** اضافه کن:

| نام Secret | مقدار |
|---|---|
| `TELEGRAM_BOT_TOKEN` | توکن ربات از BotFather |
| `GITHUB_TOKEN` | Fine-grained PAT با دسترسی Contents: Read-only برای فقط همین ریپو |
| `TELEGRAM_WEBHOOK_SECRET` | یک رشته تصادفی طولانی که خودت می‌سازی |
| `GLOBALPING_TOKEN` | اختیاری؛ توکن حساب رایگان Globalping، بودجه پروب پروکسی را از ۱۵۰ به ۳۰۰ تست در هر refresh می‌رساند |

بدون `TELEGRAM_WEBHOOK_SECRET`، Worker عمداً همه آپدیت‌های
تلگرام را رد می‌کند (fail-closed).

برای ساخت PAT در GitHub:

**Settings → Developer settings → Personal access tokens →
Fine-grained tokens → Generate new token**

فقط همین ریپو را انتخاب کن و در Repository permissions مقدار
**Contents** را روی **Read-only** بگذار. دسترسی نوشتن لازم نیست.

بعد از افزودن Variables/Secrets، اگر Cloudflare دکمه **Deploy**
نشان داد، دوباره Deploy کن.

### دسترسی صاحب ربات و دوستان

پیام اسکن فقط برای صاحب ربات ارسال می‌شود، چون GitHub آن را فقط
به `TELEGRAM_CHAT_ID` در GitHub Secrets می‌فرستد. برای اینکه
دوستان هم بتوانند `/start` بزنند و از دکمه‌ها استفاده کنند، در
Cloudflare هر دو Variable زیر را حذف یا خالی کن:

```text
ALLOWED_CHAT_IDS =
ALLOWED_USER_IDS =
```

در این حالت هر کسی که ربات را باز کند می‌تواند آخرین لیست‌ها را
بگیرد و تست شخصی بگیرد. اگر فقط دوستان مشخصی مدنظرند، آی‌دی
چت/کاربر خودت و آن‌ها را با کاما در همین دو Variable بگذار.
اعتبارسنجی `TELEGRAM_WEBHOOK_SECRET` همچنان برقرار است.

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
2. دکمه‌ها باید پایین صفحه، بالای صفحه‌کلید دیده شوند.
3. «دریافت ۱۰ کانفیگ برتر» را بزن؛ Worker باید آخرین لیست
   ذخیره‌شده در `latest_top10.json` را بفرستد، بدون اینکه اسکن
   جدید اجرا شود.
4. دکمه‌های اینلاین پیام‌های قدیمی هم بعد از وصل‌شدن webhook کار
   می‌کنند.

اگر دکمه جواب نداد، به‌ترتیب این‌ها را چک کن: Worker واقعاً Deploy
شده باشد، هر سه Secret اصلی و دو مقدار `GITHUB_OWNER`/`GITHUB_REPO`
درست باشند، پاسخ setWebhook برابر `ok:true` باشد و اگر ربات فقط
برای افراد مشخص تنظیم شده، `ALLOWED_CHAT_IDS`/`ALLOWED_USER_IDS`
آی‌دی تو/دوستان را اشتباه محدود نکرده باشند؛ برای دسترسی همه، هر
دو را خالی کن.

برای حذف webhook در صورت نیاز:

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/deleteWebhook"
```

## بودجه زمان و تست اسکن

سقف سخت هر اجرا ۱۱ دقیقه است و مرحله‌ها به زمان شروع لنگرند:
fetch تا ثانیه ۹۰، geo تا ۱۸۰، TCP تا ۳۰۰، تونل تا ۴۸۰، تست سرعت
تا ۵۴۰، تست عمیق تا ۶۱۵ و ۴۵ ثانیه آخر برای ذخیره/تلگرام.

- TCP روی همه کانفیگ‌های dedup‌شده (Hysteria2 چون UDP است رد
  نمی‌شود)، بعد حداکثر ۱۲۰۰۰ نامزد اولویت‌دار تست تونل می‌گیرند؛
  در بدترین حالت مهلت مرحله این سقف را می‌بُرد و plainها اول‌اند.
- تست سرعت: حداکثر ۶۰۰ نامزد در دسته‌های ۱۶۰تایی، دانلود حداکثر
  ۱MB از `speed.cloudflare.com` از داخل تونل؛ برای حداکثر ۴۰
  شکست امیدوارکننده یک retry با ۵۱۲KB. تست‌نشده «skipped» است،
  نه «failed». اگر سرعت شکست بخورد عدد ساختگی نوشته نمی‌شود.
- تست عمیق: حداکثر ۲۰۰ نامزد برتر، دانلود پایدار تا ۱۰MB در
  پنجره ۸ ثانیه‌ای + تأخیر واقعی YouTube/HTTPS.
- پروب ایران در اسکن خاموش است (بودجه صفر)؛ سقف‌های خاموش کد
  برای اگر روزی دوباره روشن شود: Globalping ‏۷۰×۳ + TLS ‏۱۲×۳ =
  ۲۴۶ تست از سقف ۲۵۰ در ساعت، check-host حداکثر ۴۰ (با فاصله
  ۶ ثانیه‌ای عملاً حدود ۳۰ در مهلت ۱۸۰ ثانیه) و check-host.one
  ‏۱۲ در هر اجرا. در همه آن‌ها فقط `host:port` و SNI عمومی ارسال
  می‌شود، نه credential کانفیگ.
- عدد Mbps از سرور GitHub و داخل تونل است، نه سرعت اینترنت خانه
  تو. وصل‌شدن از ISP تو را فقط «تست از اینترنت من» نشان می‌دهد.

بودجه پروب پروکسی در Worker: هر refresh حداکثر ۱۵۰ تست
Globalping بدون توکن (۳۰۰ با توکن)، یعنی ۶۰٪ سقف ساعتی؛ هر
اندازه‌گیری ۲ پروب و موج‌ها ۳تایی‌اند و اگر استخر پروب ایران
خشک باشد زود abort می‌شود تا بودجه نسوزد.

## دقیقه‌های GitHub

اسکن روزانه یعنی حدود ۳۰ اجرای کامل در ماه؛ با سقف ۱۱ دقیقه‌ای هر
اجرا حداکثر حدود ۳۳۰ دقیقه در ماه، زیر سقف معمول ۲۰۰۰ دقیقه
ریپوی خصوصی رایگان. تلاش‌های ساعتی Workflow که نگهبان ردشان
می‌کند فقط چند ثانیه طول می‌کشند. ریپوی عمومی دقیقه بیشتری دارد،
ولی لاگ و فایل‌های کانفیگ عمومی می‌شوند؛ برای کانفیگ و حریم
خصوصی، ریپوی خصوصی انتخاب امن‌تری است.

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
- `latest_top10.json` و `subs/` لینک کامل کانفیگ دارند؛ ریپو را
  خصوصی نگه دار. لینک‌های ساب Worker هم برای هر کسی که لینک را
  داشته باشد قابل استفاده‌اند.
- PAT گیت‌هاب Worker فقط خواندن Contents همان یک ریپو را داشته باشد.
- در لاگ اسکن فقط شمارش و برچسب منبع نوشته می‌شود؛ URL اشتراک
  فقط با host لاگ می‌شود چون path/query می‌تواند توکن داشته باشد.
  هدف‌های تست مرورگر فقط `id/host/port/pattern`‌اند و credential
  کانفیگ به مرورگر نمی‌رسد؛ `/status.json` فقط آمار تجمیعی است.
- اگر توکن ربات لو رفت، در BotFather با `/revoke` باطلش کن و مقدار جدید
  را در GitHub Secrets و Cloudflare Secrets عوض کن.

## تاریخچه تغییرات

بخش‌های تاریخ‌دار زیر گزارش همان روزند و ممکن است اعدادشان با
رفتار فعلی بالا فرق داشته باشد؛ مرجع رفتار فعلی همین بخش‌های
بالا و خود کد است.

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
(Correction, final QA 2026-12-27: that raise was never wired --
the token only authenticates scanner requests, the workflow does
not pass it, and scan-side Iran probing is now budget-0 anyway.
The Worker proxy budget is the one the token raises, 150 -> 300.)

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


## 2026-12-27 proxy/subs/catalog/UI audit

Proxy list was thin (2) with no diagnostics in `/status.json`.
Root cause of the missing diagnostics: they lived only inside a
successfully stored payload, so an empty/failed refresh (or a
missing DO binding) left status showing the previous attempt or
nothing, and the cron swallowed errors. Now every refresh path
(stored / kept-previous-empty / skipped-fresh / store-failed /
error / live) records a sanitized aggregate attempt in the DO
(`proxy_last_attempt` + `proxy_last_refresh`, so a skip cannot
mask the last real refresh), exposed in `/status.json` and the
bot `/status` message: outcome, candidates, per-channel counts
and fetch diagnostics (pages_ok/http_errors/fetch_errors, so a
throttled channel is distinguishable from an empty one), tested/
passing/unavailable, Globalping diagnostics, probe spent/budget.
No links, hosts or secrets are recorded.

Anti-shrink: a rolling reserve of the last 30 confirmed proxies
is kept in the DO (re-probed as candidates for 7 days, carry
fill <=48h marked carried), so a list that shrank to 2 can
recover to 10 instead of being capped at the previous count.
Candidate expansion: 13 channels (added IranProxyPlus,
mtproxy_lists, MTproxy22_v2ray, axproxy, meliproxyy from the
scanner source list, weight 1), deeper paging (lazzzyturtle 8),
candidate limit 140, 45s channel-fetch deadline, and any-scope
unknowns are no longer re-probed (budget goes to fresh
candidates).

Subs/catalog: one ordering everywhere (tunnel-alive, TCP-only,
untested; plain first inside each tier, scanner quality order
preserved) for all/type/country lists and Worker subs; GitHub
subs add the TCP tier and a counts-only `subs/index.json`
(empty categories listed; 423/1070 country-type subs were empty
files, AG/EC country subs empty). Sub writes are anti-shrink
gated against the files on disk (all <50% or alive <25% keeps
previous subs unless forced), write failures and publish
failures are logged and recorded in the payload/funnel instead
of swallowed. The bot only advertises sub links that would
import non-empty, and country buttons show configs actually
available, not full-catalog totals.

UI: scanner latency/speed are labelled «پینگ اسکنر» / «سرعت
دانلود» (not the user's ping/speed), catalog rows omit unknown
metrics, and list headers state the ordering basis. Not
deployed or pushed by this change.


## 2026-12-27 round-4 sources/UI audit

Configured sources verified: 126 total (92 subscription URLs =
15 preset + 77 extra, 33 Telegram channels = 3 primary + 30
extra, 1 direct), no duplicate URLs/channels (case-insensitive).
Dead sources were invisible before: the funnel only listed
sources that produced configs. Fetch now records per-source
health (`ok`/`partial`/`empty`/`failed`/`deadline`, from the
fetch log so an HTTP-dead source differs from an emptied one),
`build_source_stats` seeds all 126 configured sources, the
funnel/log/Telegram scan message report empty/failed/deadline
counts with labels, and `state.json` keeps consecutive
empty/failed streaks (deadline misses are inconclusive;
unconfigured/stale entries pruned; streak >= 3 listed as
manual prune candidates -- fetching is never auto-disabled).

Telegram depth vs the 90s fetch budget: primary channels keep
150 messages, the 30 extra channels now fetch 100 (~5 preview
pages instead of 8), so subscription fetches queue less behind
deep channel crawls; freshness already decays to 0 past
position 60.

Bot UI honesty: sustained vs burst download speed are labelled
separately («پایدار» vs «تست کوتاه»), a measured 0 reads as
download-failed not `0.00 Mbps`, the capped `≥` flag belongs
to the figure shown (sustained preferred, in bot and
latest_top10.txt alike), negative latency never renders as a
ping, and real delay is labelled «تأخیر واقعی اسکنر», distinct
from «پینگ اسکنر» and from the user's own connection time /
quality label. List headers say ordering is plain-first then
scanner quality/download speed, not the user's ping.

Counts vs subs: country sub links now advertise the sub's
actual line count (sanitized + deduped + per-server cap, like
the GitHub files) instead of the raw catalog count; the
catalog-fallback dedupes by sanitized config identity so the
same config in the embedded slice and alive/speed pools is
counted once (alive evidence upgraded); status and the scan
message label full-catalog counts separately from GitHub sub
counts, and the funnel records embedded-slice and sub totals
next to full country/type counts. SCAN_VERSION bumped to
2026-12-27-round4-sources-ui. Not deployed or pushed by this
change.


## 2026-12-27 proxy probe-economy fix

Live refresh 10:01Z: candidates 140, tested 64, passing 0,
unavailable 64, probe_spent 210/210, outcome kept_previous_empty,
reserve 0. Reconstruction: 48 round-1 candidates + 6 eyeball
retries + 16 unconditional "still short" fresh candidates = 70
measurements x 3 probes. Every measurement was unavailable (no
probe evidence, not TCP failures): the Iran eyeball pool was dry,
the any-Iran pool was dry too, and the refresh kept feeding it
candidates until the budget was gone. Retest/TLS spent nothing
(nothing passed). Candidate order also diluted previous winners
+ lazzzyturtle to 5 of the first 12, and the reserve was never
seeded from a stored list that predated it / only survived via
kept-previous refreshes.

Now: 2 probes/measurement first pass (2/2 passes; 1/2 borderline
confirmed once, capped at 8, only when short; winners still get
a 2-probe retest, confirmed borderlines are not retested), waves
of 3 concurrent measurements, per-refresh cap 150 tests unauth /
300 with token (60% of the hourly budget), eyeball->any switch
after one dry wave with only that wave retried as canary, early
abort on a dry any-Iran pool (>=75% unavailable over >=9 attempts
or 9 consecutive unavailable; `diagnostics.early_abort`,
`probe_aborted` in the attempt record, retest/TLS/unknown-retry
skipped, budget preserved), unknown retries capped at 6
(previous/lazzzyturtle first), screening extension only while
the pool is healthy (<50% unavailable), TLS capped at 4 and
skipped when the pool is unhealthy, previous/lazzzyturtle
weights 20/20 (9 of first 12 candidates; fresh posts of a
previous/reserve endpoint no longer displace the previous copy),
and the DO seeds/tops up the reserve from the currently stored
list on reserve/status reads and kept-previous PUTs (honest
seen_at from confirmed_at/generated_at, 7d window). Replay of
the live failure now tests 6, spends 18/150, and aborts. Not
deployed or pushed by this change.


## 2026-12-27 final QA sweep (no deploy/push)

Both suites run twice, before and after the fixes below, all
green and deterministic: Python 127 tests OK (~2.4s each),
`node --check` OK, JS webhook suite 32 test groups OK (~22s
each, identical output). Worker is 229,824 bytes raw /
67,564 bytes gzip, no imports, no `console.*`, no TODO/FIXME
in code. Budget arithmetic verified: scan timeline anchors
90/180/300/480/540/615/660s; scan-side Iran probing is
budget-0 in `main()` (dormant ceilings 70x3+12x3=246<250
Globalping, check-host ~30 effective, check-host.one 12/run);
proxy refresh hard-caps at 150 probe tests unauth / 300 with
token (2 probes/measurement, waves of 3, reserves enforced by
`affordable()`). Credential sweep: logs carry counts/labels
and host-only subscription URLs; external probe payloads are
host/port/SNI only; browser test targets are id/host/port/
pattern only; `/status.json` is aggregate-only. Fixes in this
sweep: README/TRANSFER-GUIDE/workflow/docstring brought in line
with current behaviour (daily guard, 126 sources, no scan-side
Iran probing, 13 proxy channels, current buttons/outputs);
two `scanner_core` discovery logs now print host + error class
instead of a possibly token-bearing URL/exception;
`publicStatus` rebuilds count maps instead of passing stored
objects through raw (regression test added); stale pack zip
regenerated from the current tree. Not deployed or pushed.
