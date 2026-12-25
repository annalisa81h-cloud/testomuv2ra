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
- پیام ساعتی تلگرام با دکمه **«دریافت ۱۰ کانفیگ برتر»**.
- `state.json` برای حافظه/تشخیص اسکن.
- خروجی‌های کامل در Artifacts همان اجرای GitHub.

## دکمه تلگرام چطور کار می‌کند؟

GitHub Actions به‌تنهایی نمی‌تواند به کلیک دکمه تلگرام جواب فوری بدهد؛
Actions فقط هر ساعت اسکن می‌کند، `latest_top10.json` را در ریپوی خصوصی
کامیت می‌کند و پیام دکمه‌دار می‌فرستد.

برای جواب‌دادن دکمه، فایل `telegram_webhook/worker.js` باید روی یک
هاست همیشه‌روشن مثل **Cloudflare Workers** دیپلوی شود. Worker با زدن
دکمه، آخرین `latest_top10.json` را با توکن سمت سرور از ریپوی خصوصی
می‌خواند و ۱۰ کانفیگ را در تلگرام می‌فرستد. فرمان `/start` هم همان
دکمه را نشان می‌دهد.

اگر Worker دیپلوی نشود، پیام ساعتی و دکمه دیده می‌شوند ولی کلیک دکمه
جواب نمی‌گیرد. این محدودیت خود تلگرام/GitHub Actions است، نه اسکنر.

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

Workflow خودش cron ساعتی دارد:

```yaml
- cron: "0 * * * *"
```

اگر cron-job.org قبلاً هر ۳۰ دقیقه workflow را dispatch می‌کرده، یکی از
این دو کار را بکن:

- فاصله‌اش را به **هر ۱ ساعت** تغییر بده؛ یا
- اگر به زمان‌بندی خود GitHub راضی هستی، جاب cron-job.org را غیرفعال کن.

اگر هر دو هر نیم ساعت/ساعتی نامنظم اجرا شوند، اسکن تکراری و مصرف دقیقه
اضافه داری. برای تست فوری هم از **Actions → Iran config scan →
Run workflow** استفاده کن.

## راه‌اندازی دکمه با Cloudflare Workers

پیش‌نیاز: حساب Cloudflare و Node.js روی سیستم خودت، یا استفاده از
داشبورد Cloudflare برای ساخت Worker و واردکردن کد.

### روش خط فرمان

داخل پوشه `telegram_webhook`:

1. فایل نمونه را کپی کن:

   ```bash
   cp wrangler.toml.example wrangler.toml
   ```

2. در `wrangler.toml` این مقدارهای غیرمحرمانه را پر کن:
   - `GITHUB_OWNER`: نام کاربری/مالک ریپو
   - `GITHUB_REPO`: اسم ریپوی خصوصی
   - `GITHUB_BRANCH`: معمولاً `main`
   - `ALLOWED_CHAT_IDS`: آی‌دی عددی چت تو
   - `ALLOWED_USER_IDS`: آی‌دی عددی کاربر تلگرام تو

3. سه Secret را با Wrangler ثبت کن؛ مقدارها را در ترمینال خودت وارد
   می‌کنی و در فایل نوشته نمی‌شوند:

   ```bash
   npx wrangler secret put TELEGRAM_BOT_TOKEN
   npx wrangler secret put GITHUB_TOKEN
   npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
   ```

   - `GITHUB_TOKEN`: یک Fine-grained PAT فقط برای همان ریپو با دسترسی
     **Contents: Read-only**. دسترسی نوشتن لازم نیست.
   - `TELEGRAM_WEBHOOK_SECRET`: یک رشته تصادفی طولانی که خودت می‌سازی؛
     همان مقدار را در مرحله setWebhook هم می‌دهی.

4. دیپلوی کن:

   ```bash
   npx wrangler deploy
   ```

   آدرس Worker را نگه دار؛ شبیه
   `https://iran-config-scanner-bot.<subdomain>.workers.dev` است.

### وصل‌کردن webhook تلگرام

بعد از دیپلوی، یک بار `setWebhook` را صدا بزن. توکن و Secret را فقط در
سیستم خودت وارد کن و در چت نفرست. نمونه با placeholder:

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://<YOUR_WORKER>.workers.dev/",
    "secret_token": "<TELEGRAM_WEBHOOK_SECRET>",
    "allowed_updates": ["message", "callback_query"]
  }'
```

بعد در تلگرام `/start` بزن و دکمه **«دریافت ۱۰ کانفیگ برتر»** را تست کن.
اگر هنوز اولین اسکن جدید اجرا نشده و `latest_top10.json` در ریپو نیست،
Worker پیام خطای خواندن لیست می‌دهد؛ اول یک اجرای دستی GitHub بگیر.

برای حذف webhook در صورت نیاز:

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/deleteWebhook"
```

## تست سرعت و تست ایران

- تست ایران با check-host.net از نودهای دیتاسنتری داخل ایران و با
  Globalping از پروب‌های خونگی/اداری ایران انجام می‌شود. این‌ها نشانه
  قوی‌اند، ولی تضمین نمی‌کنند از ISP و اینترنت خانه تو هم وصل شود.
- کانفیگ‌های UDP مثل Hysteria2 با پروب TCP ایران سنجیده نمی‌شوند و
  وضعیتشان `unknown` می‌ماند؛ به‌خاطر تست‌نشدن حذف نمی‌شوند و سرعتشان
  از داخل تونل اندازه‌گیری می‌شود.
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
