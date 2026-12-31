// Telegram bottom-button webhook for the daily Iran config scanner.
//
// Deploy as a Cloudflare Worker. Required secrets:
//   TELEGRAM_BOT_TOKEN
//   GITHUB_TOKEN                 (fine-grained PAT, Contents: read only)
//   TELEGRAM_WEBHOOK_SECRET      (same value passed to setWebhook)
//   GLOBALPING_TOKEN             (optional; free Globalping account
//     token doubles the probe budget 250 -> 500 tests/hour)
// Required vars:
//   GITHUB_OWNER, GITHUB_REPO
// Optional vars:
//   GITHUB_BRANCH=main
//   TOP10_PATH=latest_top10.json
//   SPEED_POOL_PATH=latest_speed_pool.json (up to ~500 speed-passed
//     configs, plain-first; falls back to latest_top10.json items)
//   ALLOWED_CHAT_IDS=123,456     (optional allowlist)
//   ALLOWED_USER_IDS=123,456     (optional allowlist)
//   BOT_USERNAME=muv2tester_bot  (group commands addressed to
//   OWNER_CHAT_ID=<numeric id>   (admin-only /users list; also
//     accepted: ADMIN_CHAT_ID / TELEGRAM_CHAT_ID. If unset, the
//     scanner registers its TELEGRAM_CHAT_ID via a bot-token-
//     signed POST /api/owner-register on each scan.)
//     another bot are ignored; set this if the bot is renamed)
// If both ALLOWED_* vars are empty/unset, anyone who opens the bot
// (owner + friends) can use /start and the button. If either is
// set, only listed chat/user IDs are allowed. The scan
// notification is separate: GitHub sends it only to the owner's
// TELEGRAM_CHAT_ID secret. Webhook secret validation always applies
// when TELEGRAM_WEBHOOK_SECRET is set.
//
// GitHub Actions sends a stage-count scan notification with a
// collapsible bottom reply keyboard, but Actions cannot receive
// Telegram updates. This Worker is the always-on piece that reads
// latest_top10.json from the private repo and sends the latest stored
// configs when the bottom button (or an old inline button) is pressed.
// Pressing the config button never starts a new scan. Proxies are
// precomputed by the cron trigger (scheduled handler, every
// 15 min; adaptive: full fresh lists are skipped) into the PROXY_STORE
// Durable Object; the proxy button serves the stored list instantly.

const CALLBACK_DATA = "top10";
const BUTTON_TEXT = "ساب همه کانفیگ‌ها";
const LEGACY_BUTTON_TEXT = "دریافت ۱۰ کانفیگ برتر";
const PROXY_BUTTON_TEXT = "پروکسی";
const TOP50_BUTTON_TEXT = "۵۰ کانفیگ";
const MYTOP50_BUTTON_TEXT = "۵۰ تای برتر اینترنت من";
const COUNTRIES_BUTTON_TEXT = "کشورها";
const TYPES_BUTTON_TEXT = "نوع کانفیگ";
export const HIDE_BUTTON_TEXT = "⬇️ بستن دکمه‌ها";
const TEST_BUTTON_TEXT = "تست از اینترنت من";
const DEFAULT_TEST_PAGE_URL = "https://iran-config-scanner-bot.annalisa81h.workers.dev/test";
const COUNTRY_CODES = ["US","GB","DE","FR","FI","NL","CA","SE","CH","TR"];
export const PROXY_CHANNELS = ["lazzzyturtle",
  // میلاد's 10 named daily proxy channels (2026-12-29), verified
  // active with proxy links in public preview the same night.
  "TelMTProto", "ProxyMTProto", "iRoProxy", "Myporoxy",
  "darkproxy", "proxymtprotoir", "PinkProxy", "proxy_teIegram",
  "webproxy", "mtproxy_lists"];
// GitHub-hosted MTProto proxy lists feeding the same Iran test
// pipeline (candidates only; nothing is served untested).
export const PROXY_LIST_SOURCES = [
  { id: "radikal_ir", url: "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/countries/IR.txt" },
  { id: "radikal_top100", url: "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt" },
  { id: "argh94_proxy", url: "https://raw.githubusercontent.com/Argh94/telegram-proxy-scraper/main/proxy.txt" },
  { id: "zakky_ir", url: "https://zakky8.github.io/mtproto-proxy-pro/by_country/IR.txt" },
];
// Field results: most working proxies came from lazzzyturtle, and
// already-confirmed previous/reserve proxies are the cheapest
// source of a full list, so those two dominate candidate order.
// The old weights (6/4 vs nine weight-1 channels) diluted them to
// 5 of the first 12 candidates; at 20/20 they are ~9 of 12, with
// the proven channels (3) and newer channels (1) still represented
// for pool depth/diversity. "__previous" is the stored list +
// reserve being re-probed.
export const PROXY_CHANNEL_WEIGHTS = { lazzzyturtle: 40,
  TelMTProto: 6, ProxyMTProto: 6, iRoProxy: 4, proxymtprotoir: 4,
  Myporoxy: 3, darkproxy: 3, PinkProxy: 3, proxy_teIegram: 3,
  webproxy: 2, mtproxy_lists: 2, radikal_ir: 4, zakky_ir: 4,
  radikal_top100: 3, argh94_proxy: 2, __previous: 40 };
export const PROXY_CANDIDATE_LIMIT = 400;
export const PROXY_MAX = 100;
export const PROXY_PAGE_SIZE = 10;
// Globalping counts one "test" per probe: unauthenticated budget is
// 250 tests/hour per IP (500 with a free account token). Live
// 2026-12-27 10:01Z: candidates 140, tested 64, passing 0,
// unavailable 64, probe_spent 210/210, reserve 0. Reconstruction:
// 48 round-1 candidates + 6 eyeball retries + 16 "still short"
// fresh candidates = 70 measurements x 3 probes. Every measurement
// was unavailable (no probe evidence at all, not TCP failures), so
// the IR probe pool -- eyeball first, then any-IR -- was dry, yet
// the refresh kept feeding it candidates until the whole budget
// was gone (retest/TLS spent nothing: nothing passed). Fixes:
//  * 2 probes/measurement first pass (2/2 passes; 1/2 is borderline
//    and only confirmed if the list is short; winners still get a
//    2-probe retest, so a served proxy has 4-probe evidence);
//  * waves of 3 concurrent measurements (6 probes demanded at
//    once, not 18) so a scarce pool is not stampeded;
//  * early abort when the unavailable rate stays high (see
//    testProxiesFromIran), preserving the rest of the budget;
//  * per-refresh cap at 60% of the hourly budget, leaving room
//    for the shared Cloudflare egress IP / a retry the same hour.
export const PROXY_PROBES = 2;
export const PROXY_BUDGET_UNAUTH = 150;
export const PROXY_BUDGET_TOKEN = 300;
export const PROXY_WAVE = 3;  // concurrent measurements (scarce IR probes)
// Proxies are precomputed by the Worker's cron trigger (every
// 15 min; a full list younger than 5.5h is skipped, a thin list
// retries next quarter-hour and accumulates fresh+carried) and
// stored in a Durable Object, so the button answers instantly.
// A stored list older than this is served immediately while a
// background refresh runs; a thin list (<10) refreshes in
// background after 1h.
//
// Subrequest budget (root cause found 2026-12-31): Workers on
// the free plan allow only 50 external subrequests per
// invocation. The refresh used to spend 42 on channel pages
// (lazzzyturtle 8, four channels 4, six channels 3) + 4 on
// proxy lists = 46 before the first Globalping measurement,
// leaving ~4: the first measurement could complete (the
// occasional 1 fresh pass) and every later POST/poll threw,
// recorded as diagnostics "network" (38 of 41 attempts on
// 2026-12-31 01:01Z) while the list starved at 2. That was
// misread for days as a dry Iran probe pool. Fix: one newest
// page per channel (11 fetches; older pages are staler proxies
// anyway), one rotating list source per refresh, slower
// polling (fewer poll subrequests per measurement), and a
// hard external-subrequest counter capped at 44 per refresh
// so probing stops cleanly instead of dying on the platform
// limit. Each cron invocation gets a fresh subrequest budget,
// hence the 15-min schedule: ~12 candidates tested per run,
// accumulating over the hour, well inside Globalping's
// 250 tests/hour (<=~16 measurements x 2 probes x 4 runs).
export const PROXY_SUBREQUEST_LIMIT = 44;
const PROXY_STALE_MS = 6.5 * 60 * 60 * 1000;
const PROXY_THIN_STALE_MS = 60 * 60 * 1000;
// A refresh must never shrink the served list: fresh winners first,
// then carried-over proxies from the previous list (<=48h old) fill
// back up to the previous count (max 10), marked carried.
export const PROXY_CARRY_MAX_AGE_MS = 48 * 60 * 60 * 1000;
// Rolling reserve of recently-confirmed proxies kept in the DO:
// re-probed as candidates for up to 7 days, and used as carry
// fill (<=48h, marked carried) so one thin refresh that shrinks
// the served list to e.g. 2 does not permanently cap recovery
// at 2 (the old carry target was the previous count itself).
export const PROXY_RESERVE_MAX = 100;
export const PROXY_RESERVE_CANDIDATE_MS = 7 * 24 * 60 * 60 * 1000;
// Bootstrap seed injected only into the deployed copy on first
// deploy; the Durable Object is the durable store afterwards.
const SEED_PROXIES = null;

// Chat menu button (four-square area) command list. Registered
// via setMyCommands + setChatMenuButton on /start so the menu
// always shows every feature even if the bottom keyboard hides.
export const BOT_COMMANDS = [
  { command: "test", description: "📶 تست از اینترنت من" },
  { command: "mine", description: "🏆 کانفیگ‌های قبول‌شده اینترنت من" },
  { command: "configs", description: "🔗 ساب همه کانفیگ‌ها" },
  { command: "revokesub", description: "♻️ باطل کردن لینک ساب شخصی" },
  { command: "countries", description: "🌍 کانفیگ بر اساس کشور" },
  { command: "types", description: "🧩 نوع کانفیگ (Reality/TCP/…)" },
  { command: "proxy", description: "🔌 پروکسی تلگرام" },
  { command: "status", description: "📊 وضعیت اسکنر" },
  { command: "hide", description: "⬇️ بستن دکمه‌ها" },
  { command: "help", description: "❓ راهنما" },
  { command: "start", description: "👋 شروع و دکمه‌ها" },
];

let botMenuSetupAt = 0;
export async function setupBotMenu(env, fetchImpl = fetch, chatId = null) {
  let ok = true;
  try {
    if (!(fetchImpl === fetch && Date.now() - botMenuSetupAt < 6 * 3600 * 1000)) {
      await telegram(env, "setMyCommands",
        { commands: BOT_COMMANDS }, fetchImpl);
      if (fetchImpl === fetch) botMenuSetupAt = Date.now();
    }
    // /users is owner-only: register it only in the owner's chat
    // scope so friends never see it in their command menu.
    const ownerId = configuredAdminId(env);
    if (ownerId && String(chatId) === ownerId) {
      await telegram(env, "setMyCommands", {
        commands: [...BOT_COMMANDS,
          { command: "users", description: "👥 کاربرهای ربات (فقط تو)" },
          { command: "broadcast", description: "📣 پیام به همه کاربرها (فقط تو)" }],
        scope: { type: "chat", chat_id: Number(ownerId) },
      }, fetchImpl);
    }
  } catch { ok = false; }
  try {
    await telegram(env, "setChatMenuButton", {
      ...(chatId ? { chat_id: chatId } : {}),
      menu_button: { type: "commands" },
    }, fetchImpl);
  } catch { ok = false; }
  return ok;
}

export function inlineKeyboard() {
  // Kept so inline buttons on old hourly messages still work after
  // the webhook is deployed.
  return {
    inline_keyboard: [[{ text: BUTTON_TEXT, callback_data: CALLBACK_DATA }]],
  };
}

export function replyKeyboard(env = {}, testUrl = "") {
  // Collapsible keyboard at the bottom of the chat: is_persistent
  // false lets the user minimize it with Telegram's own keyboard
  // toggle, and the hide button (or /hide) removes it entirely;
  // /start re-sends it. The test button MUST be a web_app button
  // carrying the per-user signed token: as plain text it only
  // sends its label, the page then opens without identity and
  // personal results are lost (field bug).
  const testButton = testUrl
    ? { text: TEST_BUTTON_TEXT, web_app: { url: testUrl } }
    : { text: TEST_BUTTON_TEXT };
  return {
    // Primary action full-width first; related lists paired below.
    // Hide shares the last row so minimizing adds no extra height.
    keyboard: [[testButton],
               [{ text: BUTTON_TEXT }, { text: PROXY_BUTTON_TEXT }],
               [{ text: MYTOP50_BUTTON_TEXT }, { text: COUNTRIES_BUTTON_TEXT }],
               [{ text: TYPES_BUTTON_TEXT }, { text: HIDE_BUTTON_TEXT }]],
    resize_keyboard: true,
    is_persistent: false,
    input_field_placeholder: "یه دکمه رو انتخاب کن…",
  };
}

export function removeKeyboard() {
  return { remove_keyboard: true };
}

export async function testPageUrlForUser(env, userId) {
  const userHash = await hashUserId(
    userId, env.TELEGRAM_WEBHOOK_SECRET || "");
  const exp = Math.floor(Date.now() / 1000) + 30 * 24 * 3600;
  const token = await testSessionToken(env, userHash, exp);
  const base = String(env.TEST_PAGE_URL || DEFAULT_TEST_PAGE_URL);
  if (!token) return base;
  try {
    // set() replaces any stale t= and keeps the token in the query
    // (appending after a #fragment would hide it from the page).
    const url = new URL(base);
    url.searchParams.set("t", token);
    return url.toString();
  } catch {
    const sep = base.includes("?") ? "&" : "?";
    return `${base}${sep}t=${token}`;
  }
}

export async function replyKeyboardForUser(env, userId, chatId = null) {
  // Group/supergroup chat ids are negative: a reply keyboard there
  // is visible to every member, so it must never carry the signed
  // per-user test token (and WebApp reply buttons are private-only).
  if (userId == null || (chatId != null && Number(chatId) < 0)) {
    return replyKeyboard(env);
  }
  return replyKeyboard(env, await testPageUrlForUser(env, userId));
}

const FEEDBACK_PATTERNS = new Set([
  "plain_domain_sni", "plain_ip_no_sni", "reality_tcp",
  "reality_other", "tls_transport", "tls_other", "ss", "other",
  ...PROXY_CHANNELS, ...PROXY_LIST_SOURCES.map((x) => x.id),
  "unknown",
]);

export function feedbackKeyboard(listType, pattern) {
  const safe = FEEDBACK_PATTERNS.has(pattern) ? pattern : "unknown";
  return { inline_keyboard: [[
    { text: "✅ کار کرد", callback_data: `fb:${listType}:${safe}:ok` },
    { text: "❌ کار نکرد", callback_data: `fb:${listType}:${safe}:bad` },
  ]] };
}

export function parseFeedbackCallback(data) {
  const m = /^fb:(config|proxy):([A-Za-z0-9_]+):(ok|bad)$/
    .exec(String(data || ""));
  if (!m || !FEEDBACK_PATTERNS.has(m[2])) return null;
  return { listType: m[1], pattern: m[2], verdict: m[3] };
}

export function parseIdSet(value) {
  return new Set(
    String(value || "")
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean),
  );
}

export function isAllowed(env, chatId, userId) {
  const chats = parseIdSet(env.ALLOWED_CHAT_IDS);
  const users = parseIdSet(env.ALLOWED_USER_IDS);
  if (chats.size === 0 && users.size === 0) return true;
  return chats.has(String(chatId)) || users.has(String(userId));
}

export function configuredAdminId(env) {
  for (const key of ["OWNER_CHAT_ID", "ADMIN_CHAT_ID",
                     "TELEGRAM_CHAT_ID"]) {
    const v = String(env?.[key] || "").trim();
    if (/^-?\d+$/.test(v)) return v;
  }
  return "";
}
export function isAdmin(env, chatId, userId, storedAdminId = "") {
  const admin = configuredAdminId(env)
    || (/^-?\d+$/.test(String(storedAdminId || ""))
        ? String(storedAdminId) : "");
  if (!admin) return false;  // fail closed: no admin configured
  return String(chatId) === admin || String(userId) === admin;
}
export function sanitizeBotUser(raw, action, atIso) {
  const id = String(raw?.id ?? "");
  if (!/^\d+$/.test(id)) return null;
  const clean = (v, n) => String(v || "").replace(/[\r\n]+/g, " ")
    .trim().slice(0, n);
  return { id, first_name: clean(raw?.first_name, 64),
    last_name: clean(raw?.last_name, 64),
    username: clean(raw?.username, 32).replace(/^@/, ""),
    action: clean(action, 32) || "use",
    at: atIso || new Date().toISOString() };
}
export function formatUsersMessages(users) {
  const list = (Array.isArray(users) ? users : [])
    .slice().sort((a, b) => String(b.last_seen || "")
      .localeCompare(String(a.last_seen || "")));
  if (!list.length) {
    return ["👥 هنوز کاربری ثبت نشده. از وقتی این قابلیت فعال شد، هرکی ربات رو باز کنه یا دکمه بزنه اینجا میاد."];
  }
  const fmt = (iso) => {
    const d = new Date(iso || "");
    return Number.isNaN(d.getTime()) ? "نامشخص"
      : d.toLocaleString("fa-IR", { timeZone: "Asia/Tehran",
          dateStyle: "short", timeStyle: "short" });
  };
  const lines = list.map((u, i) => {
    const name = [u.first_name, u.last_name].filter(Boolean).join(" ")
      || "بدون اسم";
    const uname = u.username ? ` (@${escapeHtml(u.username)})` : "";
    return `${i + 1}. <b>${escapeHtml(name)}</b>${uname}\n   اولین: ${fmt(u.first_seen)} | آخرین: ${fmt(u.last_seen)} | ${Number(u.count) || 1} بار`;
  });
  const messages = [`👥 <b>کاربرهای ربات (${list.length} نفر)</b> — فقط برای تو`];
  let cur = "";
  for (const line of lines) {
    if (cur && (cur + "\n\n" + line).length > 3500) {
      messages.push(cur); cur = line;
    } else cur = cur ? cur + "\n\n" + line : line;
  }
  if (cur) messages.push(cur);
  return messages;
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function iranLabel(status) {
  return {
    iran_home_ok: "🏠🇮🇷✅ اینترنت خونگی ایران",
    iran_probe_ok: "🇮🇷✅ پروب داخل ایران",
    iran_datacenter_ok: "🇮🇷✅ سرور داخل ایران",
    iran_partial_fail: "🇮🇷⚠️ نتیجه ایران ناقص/متناقض",
    iran_fail: "🇮🇷❌ از پروب‌های ایران وصل نشد",
    unknown: "🇮🇷❔ وضعیت ایران نامشخص",
  }[status] || "🇮🇷❔ وضعیت ایران نامشخص";
}

export function formatTop10Messages(payload) {
  const items = (Array.isArray(payload?.items) ? payload.items : [])
    .filter((item) => item?.config).slice(0, 10);
  if (items.length === 0) {
    return ["📭 فعلاً کانفیگی در آخرین اسکن پیدا نشده.\nبعد از اسکن ساعتی بعدی، دوباره «دریافت ۱۰ کانفیگ برتر» رو بزن."];
  }
  const generated = payload.generated_at || "نامشخص";
  const fallbackNote = payload.selection_mode === "fallback_unknown"
    ? "\n⚠️ هیچ کانفیگ کاملاً تأییدشده‌ای پیدا نشد؛ این‌ها گزینه‌های جایگزین با وضعیت نامشخص‌اند."
    : "";
  const messages = [
    `🏆 <b>${items.length} کانفیگ برتر</b> (✅ زنده تست‌شده و ساده‌ها اول، بعد کیفیت/سرعت دانلود اسکنر؛ پینگ اینترنت تو نیست)\nآخرین اسکن: <code>${escapeHtml(generated)}</code>${fallbackNote}`,
  ];
  for (const chunk of chunkEntries(items.map((item, i) => formatConfigEntry(item, i)))) {
    messages.push(chunk.join("\n\n"));
  }
  return messages;
}

export function itemId(item) {
  const id = String(item?.id || "");
  // "single:" + id must fit Telegram's 64-byte callback_data limit.
  if (/^[A-Za-z0-9_-]{1,57}$/.test(id)) return id;
  // Fallback items (old latest_top10.json) may lack an id; derive a
  // short stable one from the config so callbacks/reports still join.
  let h1 = 0x811c9dc5, h2 = 0x01000193;
  const s = String(item?.config || id);
  for (let i = 0; i < s.length; i += 1) {
    h1 = Math.imul(h1 ^ s.charCodeAt(i), 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ s.charCodeAt(s.length - 1 - i), 0x85ebca6b) >>> 0;
  }
  return `c${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

export function isIranQualified(item) {
  // Pivot: alive (tunnel works) is the gate; no Iran probing.
  return item?.alive === true || item?.qualified === true
    || item?.iran_qualified === true
    || item?.iran_status === "alive";
}

function finiteNumberOrNull(value) {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
// Sanity cap mirroring scanner_core.MAX_REPORTED_MBPS: the
// bounded payload saturates on fast datacenter tunnels and
// reported ~99Mbps artifacts. Above the cap a config is simply
// ">= cap"; old payloads carrying 99 are clamped here too.
export const MAX_REPORTED_MBPS = 50;
export function effectiveSpeed(item) {
  const sustained = finiteNumberOrNull(item?.sustained_mbps);
  if (sustained !== null && sustained >= 0) {
    return Math.min(sustained, MAX_REPORTED_MBPS);
  }
  const speed = finiteNumberOrNull(item?.speed_mbps);
  return speed !== null && speed >= 0
    ? Math.min(speed, MAX_REPORTED_MBPS) : -1;
}
export function speedIsCapped(item) {
  // The capped flag must belong to the figure actually shown
  // (sustained preferred, mirroring run_scan.speed_is_capped):
  // a capped burst must not turn a sustained 5Mbps into
  // ">=5.00 Mbps", and vice versa.
  const sustained = finiteNumberOrNull(item?.sustained_mbps);
  if (sustained !== null && sustained >= 0) {
    return Boolean(item?.sustained_capped)
      || sustained > MAX_REPORTED_MBPS;
  }
  if (item?.speed_capped) return true;
  const speed = finiteNumberOrNull(item?.speed_mbps);
  return speed !== null && speed > MAX_REPORTED_MBPS;
}
export function speedIsSustained(item) {
  const sustained = finiteNumberOrNull(item?.sustained_mbps);
  return sustained !== null && sustained >= 0;
}
export function qualityBand(item) {
  const qb = finiteNumberOrNull(item?.quality_band);
  if (qb !== null) return Math.min(3, Math.max(0, qb));
  // Fallback mirrors run_scan.quality_band exactly, for payloads
  // predating quality_band: YouTube failing alone is not weak
  // when general HTTPS works at >=5Mbps (exit-IP YouTube block),
  // while a failed speed/deep test or a measured <2Mbps is.
  const speed = effectiveSpeed(item);
  if (item?.usability_status === "failed") return 3;
  if (item?.usability_status === "ok") {
    if (speed < 2) return 3;
    if (!item?.youtube_ok && !item?.https_ok) return 3;
    if (item?.youtube_ok && speed >= 5) return 0;
    if (item?.youtube_ok && speed >= 2) return 1;
    if (item?.https_ok && speed >= 5) return 1;
    return 2;
  }
  if (item?.speed_status === "failed") return 3;
  if (speed >= 0 && speed < 2) return 3;
  return 2;
}
export function isUsableQualified(item) {
  return isIranQualified(item) && qualityBand(item) < 3;
}
// A browser fetch to https://host:port proves only that the
// SERVER answered TCP/TLS from the user's net -- not that the
// tunnel handshake (UUID/Reality key/WS path/SS cipher) works,
// which is why "browser ok, v2ray ping none" happened. A config
// is VERIFIED for the personal top list only when ALL hold:
// scanner tunnel-tested alive + YouTube ok + sustained/burst
// speed >=2Mbps + browser TLS (resolved, not a reject) repeated
// in refinement (>=3 successes, low loss). Everything else is
// unconfirmed and must be labelled/separated, never ranked as
// a working config.
export function scannerVerified(item) {
  return isIranQualified(item) && item?.youtube_ok === true
    && effectiveSpeed(item) >= 2 && qualityBand(item) <= 1;
}
export function isVerifiedPersonal(entry, item = null) {
  const src = item || entry || {};
  const alive = isIranQualified(src) || entry?.scanner_alive === true;
  const yt = src?.youtube_ok === true || entry?.youtube_ok === true;
  const speed = Math.max(effectiveSpeed(src),
    finiteNumberOrNull(entry?.speed_mbps) ?? -1);
  const band = Math.min(qualityBand(src),
    finiteNumberOrNull(entry?.quality_band) ?? 9);
  // Plain-IP configs present no SNI, so a browser TLS probe to
  // the bare IP can never resolve (cert mismatch) -- repeated
  // "answered" + scanner tunnel/YouTube proof is their strong
  // signal. Every other shape needs resolved TLS.
  const browserStrong = entry?.evidence === "tls"
    || (entry?.evidence === "answered"
      && (entry?.pattern || item?.pattern) === "plain_ip_no_sni");
  return Boolean(alive && yt && speed >= 2 && band <= 1
    && browserStrong && entry?.refined
    && (Number(entry?.successes) || 0) >= 3
    && (Number(entry?.loss) || 0) <= 0.34
    && storedScore(entry) <= 1100);
}
export function personalRank(entry, item = null) {
  const pattern = entry?.pattern || item?.pattern || "";
  return [isVerifiedPersonal(entry, item) ? 0 : 1,
    pattern === "plain_domain_sni" ? 0
      : pattern === "plain_ip_no_sni" ? 1 : 2,
    entry?.evidence === "tls" ? 0 : 1,
    storedScore(entry)];
}
export function comparePersonal(a, b) {
  const ra = personalRank(a, a?.item), rb = personalRank(b, b?.item);
  for (let i = 0; i < ra.length; i += 1) {
    if (ra[i] !== rb[i]) return ra[i] - rb[i];
  }
  return 0;
}
// Scanner recommendation tier (run_scan.recommendation_tier):
// decent plain first, proven-weak last, proven-strong non-plain
// above ordinary fill. The payload carries the scanner's own
// tier/score; re-deriving a different order here (quality band,
// then Telegram-before-speed) undid the scanner ranking, putting
// a band-0 Reality and a slow TG config ahead of fast plain.
const PATTERN_TIER = { plain_domain_sni: 0, plain_ip_no_sni: 1,
  tls_other: 2, ss: 2, tls_transport: 3, reality_tcp: 4,
  reality_other: 4, other: 4 };
export function recommendationTier(item) {
  const tier = finiteNumberOrNull(item?.recommendation_tier);
  if (tier !== null) return tier;
  if (qualityBand(item) >= 3) return 9;
  let base = PATTERN_TIER[item?.pattern] ?? 4;
  const proto = String(item?.protocol
    || String(item?.config || "").split("://", 1)[0]).toLowerCase();
  if (base < 2 && proto === "vmess") base += 0.5;
  const speed = effectiveSpeed(item);
  const provenStrong = item?.usability_status === "ok"
    && item?.youtube_ok && item?.https_ok && speed >= 5;
  if (base >= 2 && provenStrong) return 1.75;
  if (base < 2 && speed < 0) return base + 1.25;
  if (base < 2 && item?.usability_status !== "ok" && speed < 5) {
    return base + 0.25;
  }
  return base;
}
export function aliveRank(item) {
  const score = finiteNumberOrNull(item?.quality_score);
  const delay = finiteNumberOrNull(item?.delay_ms)
    ?? finiteNumberOrNull(item?.latency_ms);
  return [recommendationTier(item),
    item?.youtube_ok ? 0 : 1,
    effectiveSpeed(item) >= 5 ? 0 : effectiveSpeed(item) >= 2 ? 1 : 2,
    // Scanner quality score when present (it already carries the
    // is_previous/shared penalties); sustained speed otherwise.
    // Source/TG is a tiebreak inside that score, never ahead of
    // a several-x throughput difference.
    -(score !== null ? score : effectiveSpeed(item)),
    delay !== null && delay >= 0 ? delay : 1e9,
    -effectiveSpeed(item),
    item?.is_previous ? 1 : 0];
}
export function sortTop50Items(items) {
  const seen = new Set(); const list = [];
  for (const item of (Array.isArray(items) ? items : [])
      .filter((i) => i?.config && isUsableQualified(i))) {
    const key = itemId(item);
    if (seen.has(key)) continue;
    seen.add(key); list.push(item);
  }
  return list.sort((a, b) => {
    const ra = aliveRank(a), rb = aliveRank(b);
    for (let i = 0; i < ra.length; i += 1) if (ra[i] !== rb[i]) return ra[i] - rb[i];
    return 0;
  });
}

function speedText(item) {
  const speed = effectiveSpeed(item);
  const yt = item?.youtube_ok ? " — ▶️ یوتیوب ✅"
    : item?.usability_status === "ok" ? " — ▶️ یوتیوب ❌" : "";
  // Labelled: this is measured download speed through the tunnel
  // on the scanner, NOT ping and NOT the user's own speed.
  // Sustained (deep download) and burst (short test) are named
  // differently: a 1MB burst presented as plain "download speed"
  // read as sustained throughput it never proved. A measured
  // 0 means the deep download delivered nothing, not a rate.
  if (speed < 0) return "سرعت دانلود نامشخص" + yt;
  if (speed === 0) return "سرعت دانلود عملاً صفر (دانلود کامل نشد)" + yt;
  return `سرعت دانلود ${speedIsSustained(item) ? "پایدار " : "(تست کوتاه) "}` +
    `${speedIsCapped(item) ? "≥" : ""}${speed.toFixed(2)} Mbps` + yt;
}
function pingText(ms) {
  const n = finiteNumberOrNull(ms);
  return n == null ? "?ms" : `${Math.round(n)}ms`;
}
function countryText(item) {
  const parts = [item?.country_flag, item?.country_name_fa,
                 item?.country_code].filter(Boolean);
  return parts.length ? parts.join(" ") : "";
}

export function formatConfigEntry(item, index, myMs = null,
    myScore = null, myEvidence = "") {
  const label = (isIranQualified(item) ? "✅ زنده تست‌شده"
    : item?.tcp_only ? "🟡 فقط TCP وصل شد"
    : item?.catalog ? "⚪ تست‌نشده" : "⚡ تست سرعت")
    + (item?.is_previous ? " — ♻️ قبلی/تکراری" : "");
  const country = countryText(item).slice(0, 60);
  const evidenceText = myEvidence === "tls" ? "TLS کامل ✅"
    : myEvidence === "answered" ? "فقط پاسخ سرور ⚠️"
    : myEvidence === "legacy" ? "تست قدیمی، دوباره تست بگیر" : "";
  const mine = myMs == null ? ""
    : ` — 📶 زمان اتصال اینترنت تو: ${pingText(myMs)}`
      + (myScore != null
        ? ` — کیفیت اتصال: ${qualityLabelFa(myScore)}` : "")
      + (evidenceText ? ` (${evidenceText})` : "");
  // Cap display fields: a huge scanner name must not push the
  // message over Telegram's 4096-char limit and lose the config.
  const name = String(item?.display_name || item?.name || "کانفیگ")
    .slice(0, 100);
  // latency_ms is tunnel latency measured by the scanner
  // (GitHub runner), never the user's ping; say so, or users
  // compare it with their own test ping and read it as speed.
  // Catalog rows carry neither metric: omit both instead of
  // printing "?ms — سرعت نامشخص" on every untested config.
  const latencyMs = finiteNumberOrNull(item?.latency_ms);
  const delayMs = finiteNumberOrNull(item?.delay_ms);
  const metrics = [
    // Negative latency is the scanner's "unmeasured" sentinel,
    // never a ping; delay_ms (real generate_204/TTFB delay) is
    // a different measurement and is labelled as such.
    ...(latencyMs != null && latencyMs >= 0
      ? [`پینگ اسکنر ${pingText(latencyMs)}`]
      : delayMs != null && delayMs >= 0
        ? [`تأخیر واقعی اسکنر ${pingText(delayMs)}`] : []),
    ...(effectiveSpeed(item) >= 0 || item?.youtube_ok
        || item?.usability_status === "ok" ? [speedText(item)] : []),
  ].join(" — ");
  return `<b>${index + 1}. ${escapeHtml(name)}</b>\n` +
    `${label}${country ? ` — ${escapeHtml(country)}` : ""}` +
    `${metrics ? ` — ${metrics}` : ""}${mine}\n` +
    `<code>${escapeHtml(item?.config || "")}</code>`;
}

export const CONFIG_CHUNK_SIZE = 5;
// Index groups actually used for chunking (a chunk may hold fewer
// than CONFIG_CHUNK_SIZE entries when configs are long). Keyboards
// must be built from these groups, not from a fixed stride, or
// "send single" buttons point at the wrong configs.
export function chunkGroups(entries) {
  const groups = []; let cur = []; let len = 0;
  (entries || []).forEach((entry, i) => {
    const add = String(entry).length + 2;
    if (cur.length && (cur.length >= CONFIG_CHUNK_SIZE || len + add > 3500)) {
      groups.push(cur); cur = []; len = 0;
    }
    cur.push(i); len += add;
  });
  if (cur.length) groups.push(cur);
  return groups;
}
export function chunkEntries(entries) {
  return chunkGroups(entries).map((g) => g.map((i) => entries[i]));
}

export function formatTop50Messages(payload) {
  const items = sortTop50Items(payload?.items).slice(0, 50);
  if (!items.length) {
    return ["📭 فعلاً کانفیگ زنده‌ای در کاتالوگ روزانه نیست.\nبعد از به‌روزرسانی روزانه، دوباره «۵۰ کانفیگ» رو بزن."];
  }
  const qualified = items.length;
  const messages = [
    `🏆 <b>${items.length} کانفیگ زنده</b> (ساده‌ها اول، بعد کیفیت/سرعت دانلود اسکنر؛ پینگ اینترنت تو نیست)` +
    (items.length < 50
      ? `\nفعلاً ${items.length} کانفیگ زنده در کاتالوگ روزانه هست.`
      : "") + `\n` +
    `آخرین اسکن: <code>${escapeHtml(payload.generated_at || "نامشخص")}</code>`,
  ];
  for (const chunk of chunkEntries(items.map((item, i) => formatConfigEntry(item, i)))) {
    messages.push(chunk.join("\n\n"));
  }
  return messages;
}

// entries: [{item, ms, score, evidence}]; sorted here by quality
// score (legacy ms-only entries are demoted via storedScore).
export function myTop50Layout(entries) {
  const all = [...(Array.isArray(entries) ? entries : [])]
    .sort(comparePersonal);
  const verified = all.filter((e) => isVerifiedPersonal(e, e.item))
    .slice(0, 50);
  const unconfirmed = all.filter((e) => !isVerifiedPersonal(e, e.item))
    .slice(0, Math.max(0, 50 - verified.length));
  const list = [...verified, ...unconfirmed];
  // Chunk groups in message order (verified chunks, then
  // unconfirmed chunks), indexes into `list`, for keyboards.
  const groups = [];
  let base = 0;
  for (const group of [verified, unconfirmed]) {
    const rendered = group.map((e, i) =>
      formatConfigEntry(e.item, base + i, e.ms, storedScore(e),
        e.evidence || (e.score ? "" : "legacy")));
    for (const g of chunkGroups(rendered)) {
      groups.push(g.map((j) => base + j));
    }
    base += group.length;
  }
  return { verified, unconfirmed, list, groups };
}
export function formatMyTop50Messages(entries, generatedAt = "") {
  const { verified, unconfirmed, list } = myTop50Layout(entries);
  if (!list.length) {
    return ["📭 هنوز نتیجه تستی برای اینترنت تو ندارم.\nVPN رو خاموش کن و اول «تست از اینترنت من» رو بزن."];
  }
  const messages = [
    (verified.length
      ? `✅ <b>${verified.length} کانفیگ تأییدشده اینترنت تو</b> — هم تونلشون با اسکنر تست شده، هم یوتیوب/سرعتشون تأییده، هم از اینترنت تو TLS کامل و تکراری گرفتن. اینا رو اول امتحان کن.`
      : `⚠️ <b>هنوز هیچ کانفیگ تأییدشده‌ای نداری.</b> تست مرورگر فقط رسیدن به سرور رو ثابت می‌کنه، نه کار کردن تونل؛ برای همین کانفیگ‌های پایین «تأییدنشده»ن و ممکنه توی v2ray پینگ ندن.`)
    + (unconfirmed.length
      ? `\n\n🟡 <b>${unconfirmed.length} کانفیگ تأییدنشده</b> (بعد از تأییدشده‌ها، جدا اومدن؛ تضمینی برای پینگ/یوتیوب نیستن).` : "")
    + `\nبرای گرفتن هر کدوم جدا، دکمه «ارسال تکی» زیر همون پیام رو بزن.`
    + (generatedAt ? `\nآخرین اسکن: <code>${escapeHtml(generatedAt)}</code>` : ""),
  ];
  let idx = 0;
  for (const [group, head] of [[verified, "✅ تأییدشده‌ها"],
      [unconfirmed, "🟡 تأییدنشده‌ها — ممکنه پینگ ندن"]]) {
    if (!group.length) continue;
    const rendered = group.map((e) =>
      formatConfigEntry(e.item, idx++, e.ms, storedScore(e),
        e.evidence || (e.score ? "" : "legacy")));
    const chunks = chunkEntries(rendered);
    chunks.forEach((chunk, ci) => messages.push(
      (ci === 0 ? `<b>${head}</b>\n\n` : "") + chunk.join("\n\n")));
  }
  return messages;
}

export function myTop50ChunkKeyboard(entriesChunk, offset = 0) {
  return { inline_keyboard: (entriesChunk || []).map((e, j) => [{
    text: `ارسال تکی ${offset + j + 1}`,
    callback_data: `single:${itemId(e.item)}`,
  }]) };
}

export function parseSingleCallback(data) {
  const m = /^single:([A-Za-z0-9_-]{1,64})$/.exec(String(data || ""));
  return m ? m[1] : null;
}

// Full catalog (all deduped configs by country, alive first).
// Compact scanner format per country: links joined by \n, flags[i]
// '2' tunnel-alive / '1' TCP-only / '0' untested, types[i] index
// into payload.type_keys. Old alive-only payloads (items arrays)
// still work through the same helpers.
export function catalogEntryItems(entry, code = "") {
  if (Array.isArray(entry?.items)) {
    // Old alive-only payloads: items may lack country fields; fill
    // them from the entry or country/type subs silently drop them.
    return entry.items.filter((item) => item?.config).map((item) => ({
      ...item,
      country_code: item?.country_code || code || entry?.code || "",
      country_name_fa: item?.country_name_fa || entry?.name_fa || "",
      country_flag: item?.country_flag || entry?.flag || "",
    }));
  }
  // Keep original indexes: filtering blank lines first would shift
  // flags/types onto the wrong configs. Tolerate CRLF endings.
  const links = String(entry?.links || "").split(/\r?\n/);
  const flags = String(entry?.flags || "");
  const types = String(entry?.types || "");
  const qualities = String(entry?.qualities || "");
  return links.map((raw, i) => {
    const config = raw.trim();
    if (!config) return null;
    return {
      config, catalog: true,
      alive: flags[i] === "2",
      tcp_only: flags[i] === "1",
      // Scanner quality_band digit ('9' = not alive-tested).
      // Dropping it made proven-weak alive plain head every
      // Worker sub/list, unlike the GitHub subs.
      quality_band: /^[0-3]$/.test(qualities[i] || "")
        ? Number(qualities[i]) : undefined,
      type: CATALOG_TYPE_KEYS[Number(types[i])] || "other",
      country_code: code || entry?.code || "",
      country_name_fa: entry?.name_fa || "",
      country_flag: entry?.flag || "",
      display_name: `${entry?.flag || ""} ${entry?.name_fa || code} ${i + 1}`.trim(),
    };
  }).filter(Boolean);
}
export const CATALOG_TYPE_KEYS = ["plain", "reality", "ws", "grpc",
  "xhttp", "trojan", "vmess", "ss", "hysteria2", "other"];
// One ordering for every catalog surface (all/type/country lists
// and Worker subs), mirroring the GitHub subs' row_key in
// run_scan.build_github_sub_files: tunnel-alive first, TCP-only
// next, untested last; proven-weak alive tails the alive tier;
// plain shapes first, then quality band. Stable inside a group.
// Previously all/type subs were country-by-country, so an
// untested (or proven-weak) config from the largest country
// preceded strong alive configs from every other one.
export function catalogRank(item) {
  const type = CATALOG_TYPE_KEYS.includes(item?.type)
    ? item.type : configType(item);
  const alive = isIranQualified(item);
  const band = qualityBand(item);
  return [alive ? 0 : item?.tcp_only ? 1 : 2,
          alive && band >= 3 ? 1 : 0,
          type === "plain" ? 0 : 1,
          alive ? band : 9];
}
export function sortCatalogItems(items) {
  return [...(items || [])].map((item, i) => [item, i])
    .sort((a, b) => {
      const ra = catalogRank(a[0]), rb = catalogRank(b[0]);
      for (let k = 0; k < ra.length; k += 1) {
        if (ra[k] !== rb[k]) return ra[k] - rb[k];
      }
      return a[1] - b[1];
    }).map(([item]) => item);
}
export function catalogAllItems(payload, { country = "", type = "" } = {}) {
  const out = [];
  const countries = payload?.countries || {};
  const codes = Object.keys(countries)
    .sort((a, b) => (countries[b]?.count || 0) - (countries[a]?.count || 0));
  for (const code of codes) {
    if (country && code !== country) continue;
    for (const item of catalogEntryItems(countries[code], code)) {
      const itemType = CATALOG_TYPE_KEYS.includes(item.type) ? item.type : configType(item);
      if (type && itemType !== type) continue;
      out.push(item);
    }
  }
  return sortCatalogItems(out);
}
export function catalogTypeCounts(payload) {
  if (payload?.type_counts && Object.keys(payload.type_counts).length) {
    return payload.type_counts;
  }
  const counts = {};
  for (const item of catalogAllItems(payload)) {
    const t = item.type || configType(item);
    counts[t] = (counts[t] || 0) + 1;
  }
  return counts;
}

export const COUNTRY_PAGE_SIZE = 40;
// Counts the user can actually open: entry.count is the full
// catalog total, but the embedded slice may carry far fewer
// links (or none that survive sanitizing, e.g. AG/EC subs were
// empty files behind a non-zero button). When links/items are
// present, count those; counts-only legacy entries keep count.
export function countryAvailable(entry, code = "") {
  if (typeof entry?.links === "string"
      || (Array.isArray(entry?.items) && entry.items.length)) {
    const items = catalogEntryItems(entry, code);
    // Old items-shape entries may not carry alive flags at all;
    // then fall back to the entry's alive_count (or hide ✅).
    const flagged = items.some((i) => i.alive != null || i.tcp_only);
    return { count: items.length,
             alive: flagged ? items.filter((i) => i.alive).length
                            : (entry?.alive_count ?? null),
             items };
  }
  return { count: Number(entry?.count) || 0,
           alive: entry?.alive_count ?? null, items: null };
}
export function countryKeyboard(payload, offset = 0) {
  const countries = payload?.countries || {};
  const avail = new Map(Object.keys(countries).map(
    (c) => [c, countryAvailable(countries[c], c)]));
  const countOf = (c) => avail.get(c)?.count || 0;
  const codes = Object.keys(countries)
    .filter((c) => countOf(c) > 0)
    .sort((a, b) => countOf(b) - countOf(a));
  // Clamp stale/huge offsets to the last page instead of sending
  // an empty keyboard.
  offset = codes.length
    ? Math.min(Math.max(0, Math.floor(offset) || 0),
               Math.floor((codes.length - 1) / COUNTRY_PAGE_SIZE)
                 * COUNTRY_PAGE_SIZE)
    : 0;
  const rows = []; let row = [];
  for (const code of codes.slice(offset, offset + COUNTRY_PAGE_SIZE)) {
    const entry = countries[code] || {};
    const count = countOf(code);
    const alive = avail.get(code)?.alive;
    row.push({ text: `${entry.flag || ""} ${entry.name_fa || code} (${count}${alive != null ? ` ✅${alive}` : ""})`.trim(),
      callback_data: `country:${code}:0` });
    if (row.length === 2) { rows.push(row); row = []; }
  }
  if (row.length) rows.push(row);
  const nav = [];
  if (offset > 0) nav.push({ text: "⬅️ کشورهای قبلی",
    callback_data: `countrylist:${Math.max(0, offset - COUNTRY_PAGE_SIZE)}` });
  if (offset + COUNTRY_PAGE_SIZE < codes.length) {
    nav.push({ text: `کشورهای بعدی (${offset + COUNTRY_PAGE_SIZE + 1} تا ${Math.min(offset + COUNTRY_PAGE_SIZE * 2, codes.length)} از ${codes.length}) ➡️`,
      callback_data: `countrylist:${offset + COUNTRY_PAGE_SIZE}` });
  }
  if (nav.length) rows.push(nav);
  return { inline_keyboard: rows };
}

export function formatCountryMessages(payload, code, offset = 0) {
  const entry = payload?.countries?.[code];
  // Header promises alive-tested first; scanner order is not
  // guaranteed, so sort (stable) here. catalogEntryItems order
  // itself must stay raw for test-target refs.
  const all = sortCatalogItems(catalogEntryItems(entry, code));
  offset = all.length
    ? Math.min(Math.max(0, Math.floor(offset) || 0),
               Math.floor((all.length - 1) / 50) * 50)
    : 0;
  const items = all.slice(offset, offset + 50);
  if (!items.length) {
    return [`📭 برای ${entry?.flag || ""} ${entry?.name_fa || code} فعلاً کانفیگی در کاتالوگ روزانه نیست.\nیه کشور دیگه رو انتخاب کن یا بعد از به‌روزرسانی روزانه دوباره امتحان کن.`];
  }
  const header = `${escapeHtml(entry.flag || "")} <b>همه کانفیگ‌های ${escapeHtml(entry.name_fa || code)}</b> — ${offset + 1} تا ${offset + items.length} از ${all.length}` +
    ` (✅ ${all.filter((i) => i.alive).length} زنده تست‌شده اول لیست، بعد ساده‌ها)` +
    `\nبه‌روزرسانی روزانه: <code>${escapeHtml(payload.generated_at || "نامشخص")}</code>`;
  const messages = [header];
  for (const chunk of chunkEntries(items.map((item, i) => formatConfigEntry(item, offset + i)))) {
    messages.push(chunk.join("\n\n"));
  }
  return messages;
}
export function countryMoreKeyboard(code, offset, total) {
  if (offset + 50 >= total) return null;
  return { inline_keyboard: [[{ text: `۵۰ تای بعدی (${offset + 51} تا ${Math.min(offset + 100, total)} از ${total})`,
    callback_data: `country:${code}:${offset + 50}` }]] };
}

export const CONFIG_TYPES = [
  ["plain", "TCP+TLS ساده"], ["reality", "Reality"], ["ws", "WS"],
  ["grpc", "gRPC"], ["xhttp", "XHTTP/HTTPUpgrade"],
  ["trojan", "Trojan"], ["vmess", "VMess"], ["ss", "Shadowsocks"],
  ["hysteria2", "Hysteria2"], ["other", "سایر"],
];
export function configType(item) {
  const proto = String(item?.protocol || "").toLowerCase();
  const transport = String(item?.transport || "").toLowerCase();
  const security = String(item?.security || "").toLowerCase();
  const pattern = String(item?.pattern || "");
  if (proto === "hysteria2" || proto === "hy2") return "hysteria2";
  if (proto === "ss") return "ss";
  if (transport === "grpc") return "grpc";
  if (transport === "xhttp" || transport === "httpupgrade") return "xhttp";
  if (transport === "ws") return "ws";
  if (security === "reality" || pattern.startsWith("reality")) return "reality";
  if (pattern.startsWith("plain_")) return "plain";
  if (proto === "trojan") return "trojan";
  if (proto === "vmess") return "vmess";
  if (transport === "tcp" && security === "tls") return "plain";
  return "other";
}
export function groupByType(items) {
  // All catalog items (alive first), not only alive-tested.
  const groups = {};
  const seen = new Set();
  const ordered = sortCatalogItems(items);
  for (const item of ordered) {
    const id = itemId(item);
    if (seen.has(id)) continue;
    seen.add(id);
    const t = item.type && CATALOG_TYPE_KEYS.includes(item.type)
      ? item.type : configType(item);
    (groups[t] = groups[t] || []).push(item);
  }
  return groups;
}
export function typeKeyboard(items, counts = null) {
  const groups = counts ? null : groupByType(items);
  const rows = []; let row = [];
  for (const [key, label] of CONFIG_TYPES) {
    const count = counts ? (counts[key] || 0) : (groups[key]?.length || 0);
    if (!count) continue;
    row.push({ text: `${label} (${count})`, callback_data: `type:${key}:0` });
    if (row.length === 2) { rows.push(row); row = []; }
  }
  if (row.length) rows.push(row);
  return { inline_keyboard: rows };
}
export function formatTypeMessages(items, type, offset = 0, generatedAt = "") {
  const label = (CONFIG_TYPES.find(([k]) => k === type) || [type, type])[1];
  const all = groupByType(items)[type] || [];
  offset = all.length
    ? Math.min(Math.max(0, Math.floor(offset) || 0),
               Math.floor((all.length - 1) / 50) * 50)
    : 0;
  const chunk = all.slice(offset, offset + 50);
  if (!chunk.length) return [`📭 کانفیگی از نوع ${label} در کاتالوگ روزانه نیست.\nیه نوع دیگه رو انتخاب کن یا بعد از به‌روزرسانی روزانه دوباره امتحان کن.`];
  const messages = [`<b>همه کانفیگ‌های ${escapeHtml(label)}</b> (✅ زنده تست‌شده اول) — ${offset + 1} تا ${offset + chunk.length} از ${all.length}` +
    (generatedAt ? `\nبه‌روزرسانی روزانه: <code>${escapeHtml(generatedAt)}</code>` : "")];
  for (const part of chunkEntries(chunk.map((item, i) => formatConfigEntry(item, offset + i)))) {
    messages.push(part.join("\n\n"));
  }
  return messages;
}
export function typeMoreKeyboard(type, offset, total) {
  if (offset + 50 >= total) return null;
  return { inline_keyboard: [[{ text: `۵۰ تای بعدی (${offset + 51} تا ${Math.min(offset + 100, total)} از ${total})`,
    callback_data: `type:${type}:${offset + 50}` }]] };
}

export const WORKER_BASE_URL =
  "https://iran-config-scanner-bot.annalisa81h.workers.dev";
// GitHub-hosted subs (raw files in the scanner repo): میلاد
// confirmed the DE file imports in v2rayNG, so all/alive, every
// country, every type and every country+type sub live on GitHub.
// Only the personal mine/<token> sub stays on this Worker.
export function githubSubPath(path) {
  const p = String(path);
  if (p === "all" || p === "alive" || /^all-\d+$/.test(p))
    return `subs/${p}`;
  let m = p.match(/^type\/([a-z0-9]+)$/);
  if (m && CONFIG_TYPES.some(([k]) => k === m[1]))
    return `subs/type/${m[1]}`;
  m = p.match(/^([A-Z]{2}|\?\?)(?:\/([a-z0-9]+))?$/);
  if (m) {
    const name = m[1] === "??" ? "unknown" : m[1];
    if (!m[2]) return `subs/country/${name}`;
    if (CONFIG_TYPES.some(([k]) => k === m[2]))
      return `subs/country-type/${name}-${m[2]}`;
  }
  return "";
}
export function githubSubUrl(env, path) {
  const rel = githubSubPath(path);
  if (!rel) return "";
  const owner = env?.GITHUB_OWNER || "annalisa81h-cloud";
  const repo = env?.GITHUB_REPO || "testomuv2ra";
  const branch = env?.GITHUB_BRANCH || "main";
  return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rel}`;
}
export function subUrl(env, path) {
  const github = githubSubUrl(env, path);
  if (github) return github;
  const base = String(env?.WORKER_URL || WORKER_BASE_URL).replace(/\/+$/, "");
  const encoded = String(path).split("/")
    .map(encodeURIComponent).join("/");
  return `${base}/sub/${encoded}`;
}
const UUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function b64urlEncodeText(text){const b=new TextEncoder().encode(text);let bin="";for(let i=0;i<b.length;i+=8192)bin+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(bin).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function b64EncodeText(text){const b=new TextEncoder().encode(text);let bin="";for(let i=0;i<b.length;i+=8192)bin+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(bin);}
function b64DecodeText(text){let x=String(text).replace(/-/g,"+").replace(/_/g,"/");x+="=".repeat((4-x.length%4)%4);const bin=atob(x);return new TextDecoder().decode(Uint8Array.from(bin,c=>c.charCodeAt(0)));}
// Join key across catalog/alive-pool/personal entries: the same
// config carries different ids and display fragments in each
// payload, so id-only joins silently missed scanner youtube/
// speed data. Sanitized config (fragment/name stripped) matches.
export function configJoinKey(itemOrConfig) {
  const cfg = typeof itemOrConfig === "string"
    ? itemOrConfig : String(itemOrConfig?.config || "");
  return sanitizeConfigForSub(cfg) || cfg.split("#")[0].trim();
}
export function sanitizeConfigForSub(raw) {
  let cfg=String(raw||"").trim();
  if(!cfg||/[\u0000-\u001f\u007f]/.test(cfg)||cfg.length>8192)return "";
  let scheme=cfg.split("://")[0].toLowerCase();
  if(scheme==="hy2")scheme="hysteria2";
  if(!["vless","vmess","trojan","ss","hysteria2"].includes(scheme))return "";
  cfg=scheme+cfg.slice(cfg.indexOf("://"));
  if(scheme==="vmess"){
    try{
      const j=JSON.parse(b64DecodeText(cfg.slice(8).split("#")[0]));
      const port=Number(j.port);
      if(!j.add||!UUID_RE.test(String(j.id||""))||!Number.isInteger(port)||port<1||port>65535)return "";
      const net=String(j.net||"tcp").toLowerCase();
      if(!["tcp","ws","grpc","http","h2","quic","kcp"].includes(net))return "";
      const clean={v:"2",ps:"config",add:String(j.add),port:String(port),id:String(j.id),aid:String(Number(j.aid)||0),scy:String(j.scy||"auto"),net,type:String(j.type||"none"),host:String(j.host||""),path:String(j.path||""),tls:String(j.tls||""),sni:String(j.sni||""),alpn:String(j.alpn||""),fp:String(j.fp||"")};
      if(clean.fp&&!["chrome","firefox","safari","ios","android","edge","360","qq","random","randomized"].includes(clean.fp))clean.fp="";
      return "vmess://"+b64EncodeText(JSON.stringify(clean));
    }catch{return "";}
  }
  let u;try{u=new URL(cfg);}catch{return "";}
  const port=Number(u.port);
  if(!u.hostname||!u.username||!Number.isInteger(port)||port<1||port>65535)return "";
  if(scheme==="vless"&&!UUID_RE.test(decodeURIComponent(u.username)))return "";
  if(scheme==="ss"){
    // Require SIP002 userinfo that decodes to method:password; reject plugins.
    if(u.searchParams.has("plugin"))return "";
    try{const dec=b64DecodeText(decodeURIComponent(u.username));const m=dec.split(":")[0].toLowerCase();if(!["aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"].includes(m))return "";u.username=b64urlEncodeText(dec);}catch{return "";}
  }
  // Drop params v2rayNG builds choke on / newer-core-only params.
  const keep=new Set(["type","security","sni","host","path","serviceName","flow","fp","alpn","pbk","sid","encryption","allowInsecure","insecure","headerType","seed","mode","obfs","obfs-password","ports","upmbps","downmbps"]);
  for(const k of [...u.searchParams.keys()])if(!keep.has(k))u.searchParams.delete(k);
  const enc=u.searchParams.get("encryption");
  if(enc&&enc!=="none")return "";
  const type=(u.searchParams.get("type")||"").toLowerCase();
  if(type==="raw")u.searchParams.set("type","tcp");
  else if(type&&!["tcp","ws","grpc","httpupgrade","xhttp","http","h2","quic","kcp"].includes(type))return "";
  const sec=(u.searchParams.get("security")||"").toLowerCase();
  if(sec&&!["none","tls","reality"].includes(sec))return "";
  const fp=(u.searchParams.get("fp")||"").toLowerCase();
  if(fp&&!["chrome","firefox","safari","ios","android","edge","360","qq","random","randomized"].includes(fp))u.searchParams.delete("fp");
  const flow=u.searchParams.get("flow")||"";
  if(flow&&flow!=="xtls-rprx-vision")u.searchParams.delete("flow");
  if(sec==="reality"){
    if(!/^[A-Za-z0-9_-]{43}$/.test(u.searchParams.get("pbk")||""))return "";
    const sid=u.searchParams.get("sid")||"";
    if(sid&&!/^[0-9a-fA-F]{2,16}$/.test(sid))return "";
  }
  if(!["none","http"].includes(u.searchParams.get("headerType")||"none"))u.searchParams.delete("headerType");
  if(!["auto","gun","multi","packet-up","stream-one","stream-up"].includes(u.searchParams.get("mode")||"auto"))u.searchParams.delete("mode");
  for(const k of ["allowInsecure","insecure"]){
    const v=(u.searchParams.get(k)||"").toLowerCase();
    if(v==="true")u.searchParams.set(k,"1");
    if(v==="false")u.searchParams.set(k,"0");
  }
  if(scheme==="vless"&&!u.searchParams.has("encryption"))u.searchParams.set("encryption","none");
  u.hash="";
  const out=u.toString();
  return /[^\x00-\x7F]| /.test(out)?"":out;
}
export function subscriptionLines(items, limit = Infinity) {
  const seen=new Set();const lines=[];
  for(const item of items||[]){
    const cfg=sanitizeConfigForSub(item?.config);
    if(!cfg||seen.has(cfg))continue;
    seen.add(cfg);
    // Unique short ASCII name: duplicate/Persian/emoji names break some clients.
    const name=`config-${lines.length+1}`;
    if(cfg.startsWith("vmess://")){
      // v2rayNG base64-decodes everything after vmess://; a
      // #name fragment makes it drop every VMess on import.
      // Name goes in the JSON "ps" field, no fragment.
      const j=JSON.parse(b64DecodeText(cfg.slice(8)));j.ps=name;
      lines.push("vmess://"+b64EncodeText(JSON.stringify(j)));
    }else lines.push(cfg+"#"+name);
    if(lines.length>=limit)break;
  }
  return lines;
}
// Exact line count of the GitHub sub for these items: sanitized,
// exact-deduped, at most maxPerServer credentials per server
// host:port (run_scan.subscription_lines). Counting merely
// sanitizable configs overstated every country/type sub: ten
// credentials on one server import as two lines, not ten.
function subLineCounter(maxPerServer) {
  const seen = new Set(); const perServer = new Map(); let count = 0;
  return {
    add(item) {
      const cfg = sanitizeConfigForSub(item?.config);
      if (!cfg || seen.has(cfg)) return;
      if (maxPerServer) {
        let key = "";
        if (cfg.startsWith("vmess://")) {
          try {
            const j = JSON.parse(
              b64DecodeText(cfg.slice(8).split("#")[0]));
            key = `${String(j.add || "").toLowerCase()}:${j.port}`;
          } catch { key = ""; }
        } else {
          try {
            const u = new URL(cfg);
            key = `${u.hostname.toLowerCase()}:${u.port}`;
          } catch { key = ""; }
        }
        if (key) {
          if ((perServer.get(key) || 0) >= maxPerServer) return;
          perServer.set(key, (perServer.get(key) || 0) + 1);
        }
      }
      seen.add(cfg); count += 1;
    },
    get count() { return count; },
  };
}
export function subscriptionLineCount(items, maxPerServer = 2) {
  const counter = subLineCounter(maxPerServer);
  for (const item of items || []) counter.add(item);
  return counter.count;
}
// One pass for a country's total + per-type sub counts (the
// per-type subs dedup/cap independently, like their files).
export function subscriptionCountsByType(items, typeOf,
    maxPerServer = 2) {
  const total = subLineCounter(maxPerServer);
  const byType = new Map();
  for (const item of items || []) {
    total.add(item);
    const type = typeOf(item);
    if (!byType.has(type)) byType.set(type, subLineCounter(maxPerServer));
    byType.get(type).add(item);
  }
  const counts = {};
  for (const [type, counter] of byType) {
    if (counter.count) counts[type] = counter.count;
  }
  return { total: total.count, byType: counts };
}
export function subscriptionBody(items, limit = Infinity) {
  // One config per line inside the base64 payload, LF endings, trailing LF.
  const lines=subscriptionLines(items,limit);
  if(!lines.length)return "";
  const bytes=new TextEncoder().encode(lines.join("\n")+"\n");
  let bin="";for(let i=0;i<bytes.length;i+=8192)bin+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(bin);
}
export function filterSubscriptionItems(items, { country = "", type = "" } = {}) {
  const seen = new Set(); const out = [];
  for (const item of items || []) {
    if (!item?.config || /[\r\n]/.test(String(item.config))) continue;
    if (country && String(item.country_code || "").toUpperCase() !== country) continue;
    const itemType = CATALOG_TYPE_KEYS.includes(item.type) ? item.type : configType(item);
    if (type && itemType !== type) continue;
    const id = itemId(item);
    if (seen.has(id)) continue;
    seen.add(id); out.push(item);
  }
  return sortCatalogItems(out);
}
export function subscriptionResponse(items, { title, plain = false,
  cacheControl = "public, max-age=60" } = {}) {
  const lines = subscriptionLines(items);
  if (!lines.length) return null;
  // Default is a standard base64 subscription for v2rayNG. Plain text is
  // opt-in only. Both are inline: never force a .txt download.
  const body = plain ? lines.join("\n")+"\n" : subscriptionBody(items);
  return new Response(body, { headers: {
    "content-type": "text/plain; charset=utf-8",
    "content-disposition": "inline",
    "cache-control": cacheControl,
    "profile-title": String(title||"Configs").replace(/[^\x20-\x7e]/g,""),
    "profile-update-interval": "24",
    "x-config-count": String(lines.length),
  } });
}
export async function handleSubscription(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);
  // Tolerate a trailing slash copied with the personal sub link.
  const pathname = url.pathname.replace(/\/+$/, "");
  const mine = /^\/sub\/mine\/(.+)$/.exec(pathname);
  if (mine) {
    let token = "";
    try { token = decodeURIComponent(mine[1]); } catch { /* 404 below */ }
    const verified = await verifyPersonalSubTokenFull(env, token);
    if (!verified) return new Response("Not found", { status: 404 });
    const userHash = verified.userHash;
    const state = await personalSubState(env, userHash, "hit");
    if (state.version !== verified.version) {
      return new Response("This subscription link was revoked. Get a new one from the bot.", {
        status: 410, headers: { "content-type": "text/plain; charset=utf-8",
          "cache-control": "private, no-store" } });
    }
    if (state.limited) {
      return new Response("Too many subscription updates. Try again in a minute.", {
        status: 429, headers: { "content-type": "text/plain; charset=utf-8",
          "retry-after": String(state.retry_after || 60),
          "cache-control": "private, no-store" } });
    }
    const stored = await getUserResults(env, userHash);
    const cutoff = Date.now() - 14 * 24 * 3600 * 1000;
    const items = [...(stored?.top || [])]
      .filter((t) => t.config && (!t.ts || t.ts >= cutoff)
        && isVerifiedPersonal(t))
      .sort(comparePersonal)
      .map((t) => ({ config: t.config }));
    const response = subscriptionResponse(items, {
      title: "My-Passed-Configs",
      plain: url.searchParams.get("format") === "plain",
      cacheControl: "private, no-store",
    });
    if (!response) {
      return new Response("No verified configs in this subscription yet. Run the test in the bot again; unconfirmed configs are not included because they may not ping in v2ray.", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8",
          "content-disposition": "inline",
          "cache-control": "private, no-store", "x-config-count": "0" } });
    }
    return response;
  }
  let parts;
  try {
    parts = pathname.split("/").filter(Boolean).slice(1)
      .map((x) => decodeURIComponent(x).toLowerCase());
  } catch { return new Response("Not found", { status: 404 }); }
  let country = "", type = "", title = "All-Configs", aliveOnly = false;
  const typeKeys = new Set(CONFIG_TYPES.map(([k]) => k));
  if (parts.length === 1 && parts[0] === "all") {
    // every catalog config, alive-tested first
  } else if (parts.length === 1 && parts[0] === "alive") {
    aliveOnly = true; title = "Alive-Configs";
  } else if (parts.length === 1 && (/^[a-z]{2}$/.test(parts[0]) || parts[0] === "??")) {
    country = parts[0].toUpperCase(); title = `All-${country}`;
  } else if (parts.length === 2 && parts[0] === "type" && typeKeys.has(parts[1])) {
    type = parts[1]; title = `All-${type}`;
  } else if (parts.length === 2 && (/^[a-z]{2}$/.test(parts[0]) || parts[0] === "??") && typeKeys.has(parts[1])) {
    country = parts[0].toUpperCase(); type = parts[1];
    title = `All-${country}-${type}`;
  } else {
    return new Response("Not found", { status: 404 });
  }
  try {
    const payload = await fetchCatalog(env, fetchImpl);
    const all = catalogAllItems(payload, { country, type });
    // Unlimited: return every valid, deduplicated catalog config.
    const items = filterSubscriptionItems(all, { country, type })
      .filter((item) => !aliveOnly || isIranQualified(item));
    const response = subscriptionResponse(items, {
      title, plain: url.searchParams.get("format") === "plain" });
    if (!response) {
      return new Response("No valid configs in this subscription yet. Try again after the next scan.", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8",
          "content-disposition": "inline",
          "cache-control": "no-store", "x-config-count": "0" } });
    }
    return response;
  } catch {
    return new Response("", { status: 503,
      headers: { "content-type": "text/plain; charset=utf-8" } });
  }
}

export function githubContentsUrl(env, filePath) {
  const owner = encodeURIComponent(env.GITHUB_OWNER || "");
  const repo = encodeURIComponent(env.GITHUB_REPO || "");
  const path = String(filePath || env.TOP10_PATH || "latest_top10.json")
    .split("/")
    .map(encodeURIComponent)
    .join("/");
  const branch = encodeURIComponent(env.GITHUB_BRANCH || "main");
  return `https://api.github.com/repos/${owner}/${repo}/contents/${path}?ref=${branch}`;
}

async function telegram(env, method, payload, fetchImpl = fetch, retried = false) {
  // Best-effort methods must never block or fail the action the
  // user asked for: a callback answer (expired query etc.) and
  // the typing indicator (pure UX garnish). Typing also skips
  // the 429 retry sleep -- waiting out a rate limit to show
  // "typing..." would delay the real messages behind it.
  const bestEffort = method === "answerCallbackQuery"
    || method === "sendChatAction";
  let response;
  try {
    response = await fetchWithTimeout(fetchImpl,
      `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      }, 15000,
    );
  } catch (error) {
    if (bestEffort) return { ok: false };
    throw error;
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.ok === false) {
    const retryAfter = Number(data?.parameters?.retry_after || 0);
    if (response.status === 429 && retryAfter >= 0 && retryAfter <= 30
        && !retried && method !== "sendChatAction") {
      await sleep(retryAfter * 1000);
      return telegram(env, method, payload, fetchImpl, true);
    }
    if (bestEffort) return { ok: false };
    throw new Error(`Telegram ${method} failed (${response.status}): ${data?.description || ""}`);
  }
  return data;
}

// Fire-and-forget "typing..." while a slow GitHub/catalog fetch
// runs, so a button press does not look dead for seconds. Not
// awaited by callers: it races the fetch in parallel instead of
// adding a Telegram round trip in front of it, and it can never
// reject (telegram() already swallows sendChatAction failures).
export function sendTyping(env, chatId, fetchImpl = fetch) {
  return telegram(env, "sendChatAction",
    { chat_id: chatId, action: "typing" }, fetchImpl)
    .catch(() => ({ ok: false }));
}


export function decodeHtmlEntities(value) {
  // t.me/s pages double-encode proxy hrefs (&amp;amp;port=...), so
  // decode repeatedly until stable; a single pass leaves "amp;port"
  // parameter names and extraction finds zero proxies.
  let text = String(value || "");
  for (let i = 0; i < 3; i += 1) {
    const next = text
      .replaceAll("&amp;", "&").replaceAll("&#38;", "&")
      .replaceAll("&quot;", '"').replaceAll("&#39;", "'");
    if (next === text) break;
    text = next;
  }
  return text;
}

export function fakeTlsSni(secret) {
  const clean = String(secret || "").trim().toLowerCase();
  if (!clean.startsWith("ee") || clean.length <= 34 || clean.length % 2) return "";
  try {
    const bytes = [];
    for (let i = 34; i < clean.length; i += 2) bytes.push(parseInt(clean.slice(i, i + 2), 16));
    const domain = String.fromCharCode(...bytes).toLowerCase();
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain) ? domain : "";
  } catch { return ""; }
}

function validProxyServer(server) {
  const host = validTestHost(server);
  if (host) return host;
  // Some proxy hosts use underscore labels; still reject local /
  // reserved names and anything that is not a plain domain.
  const h = String(server || "").trim().toLowerCase().replace(/\.$/, "");
  if (h.length > 253 || h === "localhost"
      || /\.(local|internal|localhost)$/.test(h)) return "";
  return /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$/.test(h)
    && /\.[a-z]{2,}$/.test(h) ? h : "";
}

export function proxySecretType(secret) {
  const clean = String(secret || "").trim().toLowerCase();
  if (clean.startsWith("ee")) return "ee";
  if (clean.startsWith("dd")) return "dd";
  return "plain";
}
export function validProxySecret(secret) {
  // MTProto secrets are 16 bytes hex/base64, optionally dd-prefixed
  // (random padding) or ee-prefixed fake-TLS (key + hex SNI domain).
  // Anything else cannot connect and only wastes probe budget.
  const clean = String(secret || "").trim();
  if (!clean || clean.length > 512 || /\s/.test(clean)) return false;
  if (/^[0-9a-f]{32}$/i.test(clean)) return true;
  if (/^dd[0-9a-f]{32}$/i.test(clean)) return true;
  if (/^ee[0-9a-f]{32}([0-9a-f]{2})+$/i.test(clean)) {
    return Boolean(fakeTlsSni(clean));
  }
  // Base64url forms of the same payloads (22 chars = 16 bytes).
  return /^[A-Za-z0-9_-]{22,128}$/.test(clean)
    && !/^[0-9a-f]+$/i.test(clean);
}

export function extractProxyLinks(html, channel) {
  const text = decodeHtmlEntities(html);
  const byEndpoint = new Map();
  const re = /(?:https?:\/\/(?:t\.me|telegram\.me)\/proxy|tg:\/\/proxy)\?[^\s"'<>]+/gi;
  let index = 0;
  for (const match of text.matchAll(re)) {
    index += 1;
    const raw = match[0].replace(/[),.;]+$/, "");
    try {
      const url = new URL(raw.replace(/^tg:\/\//i, "https://t.me/"));
      // Channel posts are untrusted: never probe private/local
      // targets from Iran eyeball probes, and cap the secret so a
      // crafted link cannot blow Telegram's message limit.
      const server = validProxyServer(url.searchParams.get("server"));
      const port = Number(url.searchParams.get("port"));
      const secret = (url.searchParams.get("secret") || "").trim();
      if (!server || !Number.isInteger(port) || port < 1 || port > 65535
          || !validProxySecret(secret)) continue;
      const item = {
        channel, server, port, secret, sni: fakeTlsSni(secret),
        secretType: proxySecretType(secret),
        link: `https://t.me/proxy?server=${encodeURIComponent(server)}&port=${port}&secret=${encodeURIComponent(secret)}`,
      };
      // Same server:port with a rotated secret is the same TCP
      // endpoint: probing it twice burns budget for identical
      // evidence. Keep the strongest secret form (ee > dd > plain),
      // newest on ties.
      const key = `${server}:${port}`;
      const rank = { ee: 2, dd: 1, plain: 0 }[item.secretType];
      const prev = byEndpoint.get(key);
      if (!prev || rank > prev.rank || rank === prev.rank) {
        byEndpoint.set(key, { item, rank, index });
      }
    } catch { /* ignore malformed links */ }
  }
  // t.me/s lists messages oldest -> newest; newest proxies first.
  return [...byEndpoint.values()]
    .sort((a, b) => b.index - a.index).map((e) => e.item);
}

export function balancedProxyCandidates(byChannel,
                                        limit = PROXY_CANDIDATE_LIMIT) {
  // Smooth weighted round-robin (lazzzyturtle-heavy, proven
  // previous proxies next, other channels represented), newest
  // first per channel, deduped by server:port endpoint, at most
  // 3 ports per host so one host cannot fill the probe budget.
  const entries = (byChannel || []).map((entry) => Array.isArray(entry)
    ? { channel: entry[0]?.channel || "", items: entry }
    : { channel: entry?.channel || entry?.items?.[0]?.channel || "",
        items: entry?.items || [] });
  const out = [];
  const seen = new Set();
  const hostCount = new Map();
  const cursor = entries.map(() => 0);
  const weight = entries.map((e) => PROXY_CHANNEL_WEIGHTS[e.channel] || 1);
  const current = entries.map(() => 0);
  while (out.length < limit) {
    const active = entries.map((e, i) => i)
      .filter((i) => cursor[i] < entries[i].items.length);
    if (!active.length) break;
    const total = active.reduce((a, i) => a + weight[i], 0);
    let pick = active[0];
    for (const i of active) {
      current[i] += weight[i];
      if (current[i] > current[pick]) pick = i;
    }
    current[pick] -= total;
    const item = entries[pick].items[cursor[pick]];
    cursor[pick] += 1;
    if (!item?.server || !item?.port) continue;
    const key = `${String(item.server).toLowerCase()}:${item.port}`;
    if (seen.has(key)) continue;
    const host = String(item.server).toLowerCase();
    if ((hostCount.get(host) || 0) >= 3) continue;
    seen.add(key);
    hostCount.set(host, (hostCount.get(host) || 0) + 1);
    out.push(item);
  }
  return out;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function fetchWithTimeout(fetchImpl, url, options = {}, timeoutMs = 12000) {
  if (typeof AbortController === "undefined") return fetchImpl(url, options);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try { return await fetchImpl(url, { ...options, signal: controller.signal }); }
  finally { clearTimeout(timer); }
}

function globalpingProbeState(entry) {
  const r = entry?.result || {};
  const status = String(r.status || "").toLowerCase();
  if (["in-progress", "in_progress", "pending", ""].includes(status)
      && !r.stats && !r.timings) return null;
  const rtts = Array.isArray(r.timings)
    ? r.timings.map((t) => t?.rtt).filter((x) => typeof x === "number")
    : [];
  if (rtts.length) return { ok: true, rtt: Math.min(...rtts) };
  if (r.timings && typeof r.timings === "object" && r.timings.tls != null) {
    return { ok: true, rtt: r.timings.total ?? null };
  }
  if (typeof r.statusCode === "number") return { ok: true, rtt: null };
  if (typeof r.stats?.rcv === "number") {
    return { ok: r.stats.rcv > 0, rtt: null };
  }
  if (["finished", "failed"].includes(status)) {
    return { ok: false, rtt: null };
  }
  return null;
}

// Returns {ok, tested, latency} or {error: reason} where reason is
// an aggregate-safe diagnostic (no_probes / rate_limited /
// http_<status> / network / timeout / empty / subrequest_limit).
// A poll failure never discards a created measurement; only a
// create 429 is terminal. `counter` (optional) is the refresh's
// external-subrequest counter: once it reaches `subLimit`, stop
// spending fetches (free-plan cap is 50/invocation; see
// PROXY_SUBREQUEST_LIMIT) instead of throwing on the platform.
async function globalpingMeasurement(fetchImpl, body, deadline,
                                     token = "", pollMs = 3000,
                                     counter = null, subLimit = Infinity) {
  const subExhausted = () => counter && counter.count >= subLimit;
  const headers = { "content-type": "application/json",
    accept: "application/json",
    "user-agent": "iran-config-scanner-webhook",
    ...(token ? { authorization: `Bearer ${token}` } : {}) };
  let created = null;
  for (let attempt = 0; attempt < 2 && !created; attempt += 1) {
    if (attempt) await sleep(Math.min(800, Math.max(0, deadline - Date.now())));
    let res;
    try {
      res = await fetchWithTimeout(fetchImpl,
        "https://api.globalping.io/v1/measurements", {
          method: "POST", headers, body: JSON.stringify(body),
        }, Math.max(1000, deadline - Date.now()));
    } catch {
      if (Date.now() >= deadline) return { error: "timeout" };
      if (attempt || subExhausted()) return { error: "network" };
      continue;
    }
    if (res.status === 429) return { error: "rate_limited" };
    if (!res.ok) {
      if (res.status >= 500 && !attempt) continue;
      return { error: `http_${res.status}` };
    }
    created = await res.json().catch(() => null);
    if (!created?.id) return { error: "empty" };
    if (created.probesCount === 0) return { error: "no_probes" };
  }
  const probesCount = Number(created.probesCount) || PROXY_PROBES;
  let firstPoll = true;
  while (Date.now() < deadline) {
    if (subExhausted()) return { error: "subrequest_limit" };
    // Polls are subrequests too: wait ~3s before the first poll
    // (a 2-packet TCP ping usually finishes by then, so one poll
    // often suffices) instead of polling at 0.6s/1.5s and burning
    // 3-5 subrequests per measurement.
    await sleep(Math.min(firstPoll ? Math.min(3000, pollMs) : pollMs,
                         Math.max(0, deadline - Date.now())));
    firstPoll = false;
    if (subExhausted()) return { error: "subrequest_limit" };
    let data = null;
    try {
      const res = await fetchWithTimeout(fetchImpl,
        `https://api.globalping.io/v1/measurements/${encodeURIComponent(created.id)}`,
        { headers }, Math.max(1000, deadline - Date.now()));
      if (res.ok) data = await res.json().catch(() => null);
      // 429/5xx on poll: keep polling until the deadline instead
      // of throwing away a measurement that may have completed.
    } catch { /* retry poll until deadline */ }
    if (!data) continue;
    const results = Array.isArray(data.results) ? data.results : [];
    const states = results.map(globalpingProbeState);
    const done = states.filter(Boolean);
    const ok = done.filter((x) => x.ok).length;
    const finished = String(data.status || "").toLowerCase() !== "in-progress";
    // Majority already decided either way: stop polling early.
    const decided = ok * 2 > probesCount
      || (done.length - ok) * 2 > probesCount;
    if (finished || done.length >= probesCount || decided) {
      if (!done.length) return { error: "empty" };
      const rtts = done.filter((x) => x.ok && x.rtt != null)
        .map((x) => x.rtt);
      return { ok, tested: done.length,
               latency: rtts.length ? Math.min(...rtts) : null };
    }
  }
  return { error: "timeout" };
}

function globalpingBody(proxy, tls = false, eyeball = true) {
  const location = eyeball
    ? { country: "IR", tags: ["eyeball-network"], limit: PROXY_PROBES }
    : { country: "IR", limit: PROXY_PROBES };
  if (tls) {
    const request = { method: "HEAD", path: "/" };
    if (proxy.sni) request.host = proxy.sni;
    return { type: "http", target: proxy.server, locations: [location],
      timeout: 10, inProgressUpdates: true,
      measurementOptions: { protocol: "HTTPS", port: proxy.port, request } };
  }
  return { type: "ping", target: proxy.server, locations: [location],
    timeout: 10, inProgressUpdates: true,
    measurementOptions: { protocol: "TCP", port: proxy.port, packets: 2 } };
}

export function proxyMajority(tcp) {
  // Majority of Iran probes with at least 2 successes: 2/2 (the
  // 2-probe first pass), 2/3 and 3/5 pass; 1/x, 2/4 and 2/5 do
  // not. A 1/2 first pass is borderline, not a pass: it is only
  // confirmed by a second measurement when the list is short.
  return Boolean(tcp && tcp.tested >= 2 && tcp.ok >= 2
    && tcp.ok * 2 > tcp.tested);
}

export function proxyScore(p) {
  const rounds = [p.tcp, p.tcp2].filter((t) => t?.tested);
  const ok = rounds.reduce((a, t) => a + t.ok, 0);
  const tested = rounds.reduce((a, t) => a + t.tested, 0);
  const latency = Math.min(...rounds.map((t) => t.latency ?? 9999));
  const type = p.secretType || proxySecretType(p.secret);
  return (tested ? (ok / tested) * 100 : 0)
    + (p.tls?.tested ? (p.tls.ok / p.tls.tested) * 25 : 0)
    + (p.channel === "lazzzyturtle" ? 8
       : PROXY_CHANNEL_WEIGHTS[p.channel] ? 3 : 0)
    + (p.previous ? 4 : 0)
    + (type === "ee" ? 6 : type === "dd" ? 3 : 0)
    + (Number(p.port) === 443 ? 2 : 0)
    - Math.min(25, (latency === 9999 ? 300 : latency) / 20);
}

export async function testProxiesFromIran(candidates, fetchImpl = fetch,
                                          opts = {}) {
  const token = opts.token || "";
  const budget = opts.budget
    || (token ? PROXY_BUDGET_TOKEN : PROXY_BUDGET_UNAUTH);
  const deadline = Date.now() + (opts.deadlineMs || 150000);
  const pollMs = opts.pollMs ?? 3000;
  const staggerMs = opts.staggerMs ?? 200;
  // External-subrequest counter shared with the channel/list
  // fetches of this refresh (see PROXY_SUBREQUEST_LIMIT). Only
  // enforced when the caller supplies a limit; direct unit-test
  // calls without one keep the old canary arithmetic.
  const subCounter = opts.subrequestCounter || null;
  const subLimit = opts.subrequestLimit ?? Infinity;
  const subExhausted = () => subCounter && subCounter.count >= subLimit;
  let spent = 0;
  let scope = "eyeball";  // switches to "any" if eyeball pool is dry
  const diagnostics = {};
  const note = (reason) => {
    if (reason) diagnostics[reason] = (diagnostics[reason] || 0) + 1;
  };
  const tested = [];
  // A pass is a first-pass majority (2/2), or a borderline first
  // pass (1/1, 1/2) whose confirmation measurement brings the
  // combined evidence to a majority with >=2 successes (2/3, 3/4).
  const isPassing = (p) => proxyMajority(p.tcp)
    || Boolean(p.confirmed && p.tcp?.tested && p.tcp2?.tested
      && p.tcp.ok + p.tcp2.ok >= 2
      && (p.tcp.ok + p.tcp2.ok) * 2 > p.tcp.tested + p.tcp2.tested);
  const passCount = () => tested.filter(isPassing).length;
  const affordable = (reserve = 0) =>
    Math.max(0, Math.floor((budget - spent) / PROXY_PROBES) - reserve);
  // Probe-pool health, per scope: "unavailable" means the
  // measurement returned no probe evidence at all (no_probes /
  // timeout / empty / http error), which says nothing about the
  // proxy. Feeding more candidates into a dry pool only burns
  // the hourly budget (live: 64/64 unavailable, 210/210 spent).
  let attempts = 0;
  let unavailableAttempts = 0;
  let consecutiveUnavailable = 0;
  const scopeAttempts = { eyeball: 0, any: 0 };
  const scopeUnavailable = { eyeball: 0, any: 0 };
  let aborted = false;
  const unavailableRate = () =>
    attempts ? unavailableAttempts / attempts : 0;
  const checkPoolDead = () => {
    if (aborted || scope !== "any") return;
    const a = scopeAttempts.any;
    // A pool that produced some evidence is intermittent, not
    // dead (live 2026-12-29 15:01Z: 14 attempts, 13
    // unavailable, 1 pass, spent 28/150, and the served list
    // shrank 10 -> 4 as carried items expired). Zero-evidence
    // pools turned out the same in practice: live 2026-12-30
    // the list stayed at 4 from 00:01Z and the 11:01Z refresh
    // aborted after 9/9 unavailable with only 18/150 spent --
    // the hourly budget resets before the next cron, so the
    // preserved budget was simply wasted while the list
    // starved. Give every dry pool the double canary
    // (18 attempts, ~36-42/150 spent, spread over more
    // waves/time so a recovering pool can reappear) before
    // aborting; most of the budget still survives for a manual
    // retry the same hour.
    // Starved list (<10 served): live 2026-12-30 15:01Z the
    // double canary worked (23 attempts, 46/150 spent, 1 fresh
    // pass among 22 unavailable) yet the list still shrank
    // 4 -> 2 as carried items expired, with 104/150 of the
    // hourly budget unused. When the served list is that thin,
    // double the canary again (36 attempts, ~72-78/150 spent):
    // the pool is intermittent enough that more waves find
    // occasional passes, and half the budget still survives.
    const previousCount = opts.previous === undefined ? null
      : (opts.previous?.items?.length || 0);
    const canaryLimit = previousCount !== null && previousCount < 10
      ? 36 : 18;
    const dead = (a >= canaryLimit
        && scopeUnavailable.any / a >= 0.75)
      || consecutiveUnavailable >= canaryLimit;
    if (dead) {
      aborted = true;
      diagnostics.early_abort = 1;
    }
  };
  // Previous winners first, then lazzzyturtle, then the other
  // proven channels; stable within a tier (tested order).
  const priority = (p) => p.previous ? 0
    : p.channel === "lazzzyturtle" ? 1
    : PROXY_CHANNEL_WEIGHTS[p.channel] ? 2 : 3;
  const byPriority = (list) => list
    .map((p, i) => [p, i])
    .sort((a, b) => priority(a[0]) - priority(b[0]) || a[1] - b[1])
    .map(([p]) => p);

  async function probeBatch(batch, { tls = false, retest = false } = {}) {
    const eyeball = scope === "eyeball";
    const batchScope = scope;
    let batchOk = 0;
    await Promise.all(batch.map(async (proxy, j) => {
      if (staggerMs) await sleep(j * staggerMs);
      if (subExhausted()) {
        // Stop cleanly at our own subrequest cap; candidates not
        // started are not evidence about the pool or the proxy.
        aborted = true;
        diagnostics.subrequest_limit = 1;
        if (tls) proxy.tls = null;
        else if (retest) proxy.tcp2 = null;
        return;
      }
      spent += PROXY_PROBES;
      attempts += 1;
      scopeAttempts[batchScope] += 1;
      const result = await globalpingMeasurement(fetchImpl,
        globalpingBody(proxy, tls, eyeball),
        Math.min(deadline, Date.now() + 40000), token, pollMs,
        subCounter, subLimit);
      if (!tls && !retest) proxy.probedScope = batchScope;
      if (result?.tested) {
        batchOk += 1;
        if (tls) proxy.tls = result;
        else if (retest) proxy.tcp2 = result;
        else { proxy.tcp = result; proxy.iranScope = batchScope; }
      } else {
        note(result?.error || "empty");
        if (result?.error === "subrequest_limit") {
          aborted = true;
          diagnostics.subrequest_limit = 1;
        } else {
          unavailableAttempts += 1;
          scopeUnavailable[batchScope] += 1;
        }
        if (tls) proxy.tls = null;
        else if (retest) proxy.tcp2 = null;
        else proxy.tcp = null;
      }
    }));
    // Batch-level streak (parallel completion order is not
    // evidence): a wave with any probe evidence resets it.
    consecutiveUnavailable = batchOk
      ? 0 : consecutiveUnavailable + batch.length;
    diagnostics.probe_attempts = attempts;
    diagnostics.unavailable_attempts = unavailableAttempts;
    checkPoolDead();
  }
  async function probeWaves(list, { tls = false, retest = false,
                                     reserve = 0 } = {}) {
    for (let i = 0; i < list.length && Date.now() < deadline; i += PROXY_WAVE) {
      if (diagnostics.rate_limited || aborted) break;
      const batch = list.slice(i, i + PROXY_WAVE)
        .slice(0, affordable(reserve));
      if (!batch.length) break;
      await probeBatch(batch, { tls, retest });
    }
  }

  // Round 1 in small waves, lazzzyturtle/previous first. Reserve
  // budget for unknown-retry + retest; stop once 12 pass (10 slots
  // + spares for retest drops / host-cap diversity).
  const queueSeen = new Set();
  const queue = (candidates || []).filter((proxy) => {
    const key = `${String(proxy?.server || "").toLowerCase()}:${proxy?.port}`;
    if (!proxy?.server || queueSeen.has(key)) return false;
    queueSeen.add(key);
    return true;
  }).map((proxy) => ({ ...proxy, tcp: null, tcp2: null }));
  let cursor = 0;
  const round1Cap = token ? 96 : 64;
  while (cursor < queue.length && tested.length < round1Cap
      && passCount() < 32 && !diagnostics.rate_limited && !aborted
      && Date.now() < deadline && affordable(16) > 0) {
    const batch = queue.slice(cursor, cursor + PROXY_WAVE)
      .slice(0, affordable(16));
    cursor += batch.length;
    tested.push(...batch);
    await probeBatch(batch);
    // Eyeball pool dry (most measurements unavailable, not merely
    // failing): switch remaining probes to any Iran probe instead
    // of burning the whole budget on no_probes/timeouts. Retry
    // only that wave (the best previous/lazzzyturtle candidates)
    // as the any-scope canary; checkPoolDead then aborts the
    // refresh if any-IR is dry too, preserving the budget.
    if (scope === "eyeball" && !diagnostics.rate_limited
        && scopeAttempts.eyeball >= PROXY_WAVE) {
      const rate = scopeUnavailable.eyeball / scopeAttempts.eyeball;
      if (rate >= 0.5 && passCount() < 32) {
        scope = "any";
        diagnostics.scope_switched = 1;
        const retry = byPriority(tested.filter((p) => !p.tcp))
          .slice(0, Math.min(PROXY_WAVE, affordable(16)));
        if (retry.length) await probeBatch(retry);
      }
    }
  }
  // Retry eyeball-unavailable candidates once on any Iran probe
  // (probe-unavailable is not "filtered"), previous/lazzzyturtle
  // first, capped at 6: unknown retries are the lowest-yield
  // spend (the old cap of 10-20 re-probed mostly other channels).
  // Skipped for candidates already probed on the any-scope, and
  // entirely once the pool is declared dead.
  if (!diagnostics.rate_limited && !aborted && passCount() < 32) {
    const unknown = byPriority(tested.filter(
      (p) => !p.tcp && p.probedScope !== "any")).slice(0, 6);
    if (unknown.length && scope === "eyeball") {
      scope = "any";
      diagnostics.scope_switched = 1;
    }
    await probeWaves(unknown, { reserve: 12 });
  }
  // Borderline first passes (1/1, 1/2) get one confirmation
  // measurement only when the list is short, previous/
  // lazzzyturtle first, capped at 8. Confirmed proxies already
  // have two measurements, so the retest round skips them.
  let confirmedCount = 0;
  const confirmBorderline = async () => {
    if (diagnostics.rate_limited || aborted || passCount() >= 32
        || confirmedCount >= 16) return;
    const borderline = byPriority(tested.filter((p) =>
      !p.confirmed && p.tcp?.tested && p.tcp.ok >= 1
      && !proxyMajority(p.tcp))).slice(0, 16 - confirmedCount);
    confirmedCount += borderline.length;
    for (const p of borderline) p.confirmed = true;
    await probeWaves(borderline, { retest: true, reserve: 10 });
  };
  await confirmBorderline();
  // Still short: extend screening to fresh candidates only while
  // the probe pool is demonstrably healthy (unavailable rate
  // <50%). The old loop spent the entire remaining budget here
  // regardless -- in the live failure that was the last 16
  // candidates into a dead pool. Bounded by the per-refresh cap
  // and a retest reserve sized to current winners.
  const extensionCap = token ? 128 : 96;
  while (cursor < queue.length && tested.length < extensionCap
      && passCount() < 32 && !diagnostics.rate_limited && !aborted
      && unavailableRate() < 0.5 && Date.now() < deadline) {
    const reserve = Math.min(12, passCount() + 2);
    if (affordable(reserve) <= 0) break;
    const batch = queue.slice(cursor, cursor + PROXY_WAVE)
      .slice(0, affordable(reserve));
    cursor += batch.length;
    tested.push(...batch);
    await probeBatch(batch);
  }
  // Borderlines found during extension get the same one
  // confirmation chance, still only when short.
  await confirmBorderline();
  let passing = tested.filter(isPassing);
  for (const p of passing) p.score = proxyScore(p);
  passing.sort((a, b) => b.score - a.score
    || (a.tcp.latency ?? 9999) - (b.tcp.latency ?? 9999));
  // Round 2: retest top candidates with fresh probes; only a
  // majority-again (or an unavailable/insufficient retest, which
  // keeps the round-1 evidence) stays. 2/2 retest passes.
  // Borderline-confirmed proxies already have two measurements
  // and are not retested a third time. If the pool was declared
  // dead, retest/TLS would only burn preserved budget for
  // unavailable results that change nothing, so both are skipped
  // and the first-pass evidence stands.
  if (!aborted) {
    await probeWaves(
      passing.filter((p) => !p.confirmed).slice(0, 32),
      { retest: true, reserve: 3 });
    passing = passing.filter((p) => p.confirmed || !p.tcp2?.tested
      || p.tcp2.tested < 2 || proxyMajority(p.tcp2));
  }
  // Fake-TLS (ee) proxies: TLS/SNI handshake evidence is a score
  // bonus only, never a gate, so it is the first spend cut: top
  // 4, only with leftover budget and a healthy pool.
  if (!aborted && unavailableRate() < 0.5) {
    await probeWaves(passing.filter((p) => p.sni).slice(0, 4),
                     { tls: true });
  }
  for (const p of passing) p.score = proxyScore(p);
  passing.sort((a, b) => b.score - a.score
    || (Math.min(a.tcp.latency ?? 9999, a.tcp2?.latency ?? 9999)
        - Math.min(b.tcp.latency ?? 9999, b.tcp2?.latency ?? 9999)));
  // Selection: at most 2 per host; up to 3 diversity reserves
  // (best non-lazzzyturtle channel picks within 15 points of the
  // cutoff) so new channels cannot displace much stronger
  // lazzzyturtle winners, then fill by score, then relax host cap.
  const selected = [];
  const hostCount = new Map();
  const take = (p, cap) => {
    if (selected.length >= PROXY_MAX || selected.includes(p)) return;
    const host = String(p.server || "").toLowerCase();
    if ((hostCount.get(host) || 0) >= cap) return;
    hostCount.set(host, (hostCount.get(host) || 0) + 1);
    selected.push(p);
  };
  if (passing.length > PROXY_MAX) {
    const cutoff = passing[PROXY_MAX - 1].score - 15;
    let reserves = 0;
    for (const channel of [...PROXY_CHANNELS.slice(1), ...PROXY_LIST_SOURCES.map((x) => x.id)]) {
      if (reserves >= 3) break;
      const best = passing.find((p) => p.channel === channel);
      if (best && best.score >= cutoff) { take(best, 2); reserves += 1; }
    }
  }
  for (const p of passing) take(p, 2);
  for (const p of passing) take(p, 99);
  selected.sort((a, b) => b.score - a.score);
  return { selected: selected.slice(0, PROXY_MAX), tested: tested.length,
           passing: passing.length,
           rateLimited: Boolean(diagnostics.rate_limited),
           aborted,
           unavailable: tested.filter((p) => !p.tcp).length,
           diagnostics, spent, budget, scope };
}

export function proxyAgeText(generatedAt, now = Date.now()) {
  const at = Date.parse(generatedAt || "");
  if (!Number.isFinite(at)) return "";
  const mins = Math.max(0, Math.round((now - at) / 60000));
  if (mins < 2) return "همین الان تست شدن";
  if (mins < 60) return `${mins} دقیقه پیش تست شدن`;
  const hours = Math.floor(mins / 60);
  const rest = mins % 60;
  return rest ? `${hours} ساعت و ${rest} دقیقه پیش تست شدن`
              : `${hours} ساعت پیش تست شدن`;
}

export function formatProxyMessages(result, page = 0) {
  const rawItems = result?.selected || result?.items || [];
  const items = (Array.isArray(rawItems) ? rawItems : [])
    .filter((p) => p?.link);
  if (!items.length) {
    return [result?.rateLimited || result?.unavailable
      ? "⚠️ تست پروکسی از ایران موقتاً در دسترس نیست.\nچند دقیقه دیگه دوباره «پروکسی» رو بزن."
      : "📭 از آخرین پروکسی‌های کانال‌ها هیچ‌کدوم از پروب‌های ایران تأیید نشدن.\nبعداً دوباره «پروکسی» رو بزن."];
  }
  const totalPages = Math.max(1, Math.ceil(items.length / PROXY_PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page | 0), totalPages - 1);
  const pageItems = items.slice(safePage * PROXY_PAGE_SIZE,
                                (safePage + 1) * PROXY_PAGE_SIZE);
  const age = proxyAgeText(result.generated_at);
  const faNum = (x) => String(x).replace(/\d/g,
    (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
  const lines = [`🔌 <b>${faNum(items.length)} پروکسی تأییدشده از ایران</b> — صفحه ${faNum(safePage + 1)} از ${faNum(totalPages)}${age ? `\n${age}` : ""}\nروی «پروکسی» بزن تا در تلگرام وصل بشه:`];
  pageItems.forEach((p, i) => {
    const latencies = [p.tcp?.latency, p.tcp2?.latency]
      .map((x) => finiteNumberOrNull(x)).filter((x) => x != null && x >= 0);
    const latency = latencies.length
      ? ` — ${Math.round(Math.min(...latencies))}ms` : "";
    const num = (x) => finiteNumberOrNull(x) ?? "?";
    const tls = p.tls?.tested
      ? ` — TLS ${num(p.tls.ok)}/${num(p.tls.tested)}` : "";
    const rounds = p.tcp2?.tested
      ? `${num(p.tcp?.ok)}/${num(p.tcp?.tested)} + تأیید دوباره ${num(p.tcp2.ok)}/${num(p.tcp2.tested)}`
      : `${num(p.tcp?.ok)}/${num(p.tcp?.tested)}`;
    const src = PROXY_CHANNELS.includes(p.channel)
      ? `@${escapeHtml(p.channel)}` : escapeHtml(p.channel);
    lines.push(`<a href="${escapeHtml(p.link)}">پروکسی ${faNum(safePage * PROXY_PAGE_SIZE + i + 1)}</a> — 🇮🇷✅ ${rounds} ${p.iranScope === "any" ? "پروب ایران" : "پروب خانگی ایران"}${latency}${tls} — ${src}`);
  });
  const carried = pageItems.filter((p) => p.carried).length;
  if (carried) {
    lines.push(`♻️ ${faNum(carried)} تای آخر از لیست قبلی موندن تا لیست کوچیک نشه؛ تازه‌تست‌شده‌ها اولن.`);
  } else if (items.length < PROXY_PAGE_SIZE) {
    lines.push(`فقط ${faNum(items.length)} پروکسی از تست ایران رد شدن؛ با پروکسی فیلترشده پرش نکردم.`);
  }
  return [lines.join("\n")];
}

// One newest page per channel: every extra page is an external
// subrequest taken from Globalping probing (free-plan cap
// 50/invocation; see PROXY_SUBREQUEST_LIMIT), and older pages
// hold staler proxies anyway. The 15-min cron re-fetches the
// newest page each run, so fresh posts are picked up quickly.
const PROXY_CHANNEL_PAGES = {};
// Per-channel fetch diagnostics are part of the refresh attempt
// record: a channel yielding 0 because t.me throttled it must be
// distinguishable from a channel that simply posted no proxies
// (the old code recorded only the count, and only on success).
async function fetchChannelProxies(fetchImpl, opts = {}) {
  const deadline = Date.now() + (opts.fetchDeadlineMs || 45000);
  const channelCounts = {};
  const channelFetch = {};
  const entries = await Promise.all(PROXY_CHANNELS.map(
    async (channel, channelIndex) => {
    // Stagger channel starts: simultaneous t.me/s bursts get
    // throttled, and a throttled channel silently yielded zero.
    if (channelIndex) await sleep(channelIndex * 75);
    const diag = { count: 0, pages_ok: 0, http_errors: 0,
                   fetch_errors: 0, empty_pages: 0 };
    const all = []; const seen = new Set();
    let before = "";
    const pages = PROXY_CHANNEL_PAGES[channel] || 1;
    for (let page = 0; page < pages && Date.now() < deadline;
         page += 1) {
      let html = "";
      // telegram.me mirror fallback on the first page only.
      const hosts = page === 0 ? ["t.me", "telegram.me"] : ["t.me"];
      for (const host of hosts) {
        if (Date.now() >= deadline) break;
        try {
          const url = `https://${host}/s/${channel}`
            + (before ? `?before=${before}` : "");
          const res = await fetchWithTimeout(fetchImpl, url, {
            headers: { "user-agent": "Mozilla/5.0 iran-config-scanner-webhook" },
          }, Math.max(1000, Math.min(10000, deadline - Date.now())));
          if (!res.ok) { diag.http_errors += 1; continue; }
          html = await res.text();
          // A block/redirect page is not a channel preview:
          // fall through to the mirror host.
          if (html.includes("tgme_") || html.includes("data-post=")
              || html.includes("/proxy?")) break;
          diag.empty_pages += 1;
          html = "";
        } catch { diag.fetch_errors += 1; /* try mirror */ }
      }
      if (!html) break;
      diag.pages_ok += 1;
      for (const item of extractProxyLinks(html, channel)) {
        const key = `${item.server.toLowerCase()}:${item.port}`;
        if (!seen.has(key)) { seen.add(key); all.push(item); }
      }
      const ids = [...html.matchAll(/data-post="[^"/]+\/(\d+)"/g)]
        .map((m) => Number(m[1])).filter(Number.isFinite);
      if (!ids.length) break;
      const next = String(Math.min(...ids));
      if (next === before) break;
      before = next;
    }
    diag.count = all.length;
    channelCounts[channel] = all.length;
    channelFetch[channel] = diag;
    return { channel, items: all };
  }));
  // GitHub proxy lists: same extraction/dedupe/diagnostics, capped
  // per list so a 700-line list cannot flood the candidate pool.
  // Only ONE list per refresh, rotating every quarter-hour: each
  // list fetch is an external subrequest taken from probing
  // (see PROXY_SUBREQUEST_LIMIT), and the lists overlap heavily.
  const listIndex = PROXY_LIST_SOURCES.length
    ? ((opts.listSourceIndex
        ?? Math.floor(Date.now() / (15 * 60 * 1000)))
       % PROXY_LIST_SOURCES.length + PROXY_LIST_SOURCES.length)
      % PROXY_LIST_SOURCES.length
    : 0;
  const listSources = PROXY_LIST_SOURCES.length
    ? [PROXY_LIST_SOURCES[listIndex]] : [];
  const listEntries = await Promise.all(listSources.map(
    async (src) => {
      const diag = { count: 0, pages_ok: 0, http_errors: 0,
                     fetch_errors: 0, empty_pages: 0 };
      let items = [];
      try {
        const res = await fetchWithTimeout(fetchImpl, src.url, {
          headers: { "user-agent": "Mozilla/5.0 iran-config-scanner-webhook" },
        }, Math.max(1000, Math.min(15000, deadline - Date.now())));
        if (!res.ok) diag.http_errors += 1;
        else {
          diag.pages_ok = 1;
          const seen = new Set();
          for (const item of extractProxyLinks(await res.text(), src.id)) {
            const key = `${item.server.toLowerCase()}:${item.port}`;
            if (!seen.has(key)) { seen.add(key); items.push(item); }
            if (items.length >= 120) break;
          }
        }
      } catch { diag.fetch_errors += 1; }
      diag.count = items.length;
      channelCounts[src.id] = items.length;
      channelFetch[src.id] = diag;
      return { channel: src.id, items };
    }));
  return { entries: [...entries, ...listEntries],
           channelCounts, channelFetch };
}

function proxyItemKey(item) {
  const parsed = extractProxyLinks(item?.link || "", item?.channel || "")[0];
  return parsed ? `${parsed.server.toLowerCase()}:${parsed.port}`
                : String(item?.link || "");
}

// Never shrink the served list: fresh winners first, then
// carried-over proxies (<=48h since last confirmed) from the
// previous list and the rolling reserve fill back up to 10.
// The old target was the previous count itself, so once a list
// shrank to 2 every later refresh was capped at 2 carried.
// An empty fresh result merges to empty so the store keeps the
// old payload (and its honest age) untouched; the attempt is
// still recorded separately (see sanitizeProxyAttempt).
export function mergeProxyPayloads(fresh, previous, now = Date.now(),
                                  reserve = []) {
  const incoming = (fresh?.items || []).filter((p) => p?.link);
  // A payload merged once already (refreshProxies, then again in
  // the DO) carries carried items inside fresh.items: they are
  // not fresh confirmations and must not reset the 48h clock or
  // inflate fresh_count. Per-item confirmed_at is the clock;
  // previous.generated_at is only the fallback for items that
  // were fresh in that payload (legacy carried items get it as
  // a one-cycle approximation, then carry the stamp).
  const confirmedMs = (item, fallbackIso) => {
    const at = Date.parse(item?.confirmed_at || item?.seen_at
      || fallbackIso || "");
    return Number.isFinite(at) ? at : null;
  };
  const carryable = (item, fallbackIso) => {
    const at = confirmedMs(item, fallbackIso);
    return at === null || now - at <= PROXY_CARRY_MAX_AGE_MS;
  };
  const freshItems = incoming.filter((p) => !p.carried);
  if (!freshItems.length) {
    return { ...fresh, items: [],
             fresh_count: 0, carried_count: 0 };
  }
  if (freshItems.length >= PROXY_MAX) {
    const items = freshItems.slice(0, PROXY_MAX);
    return { ...fresh, items,
             fresh_count: items.length, carried_count: 0 };
  }
  const incomingCarry = incoming.filter((p) => p.carried
    && carryable(p, fresh?.generated_at));
  const prevCarry = (previous?.items || []).filter((p) => p?.link
    && carryable(p, previous?.generated_at));
  const reserveCarry = (reserve || []).filter((p) => p?.link
    && carryable(p, null)
    && confirmedMs(p, null) !== null);
  const seen = new Set(freshItems.map(proxyItemKey));
  const items = [...freshItems];
  // Target: previous count (even if some previous items just
  // expired -- the reserve should backfill their slots), or
  // the reserve size when the previous list had shrunk below it.
  const prevCount = (previous?.items || [])
    .filter((p) => p?.link).length;
  const target = PROXY_MAX; // accumulate fresh + carried up to 100
  const candidates = [
    ...incomingCarry.map((p) => [p, fresh?.generated_at]),
    ...prevCarry.map((p) => [p, previous?.generated_at]),
    ...reserveCarry.map((p) => [p, null]),
  ];
  for (const [item, fallbackIso] of candidates) {
    if (items.length >= target) break;
    const key = proxyItemKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    const { seen_at: _seenAt, ...rest } = item;
    const at = confirmedMs(item, fallbackIso);
    items.push({ ...rest, carried: true,
      confirmed_at: new Date(at === null ? now : at).toISOString() });
  }
  return { ...fresh, items, fresh_count: freshItems.length,
           carried_count: items.length - freshItems.length,
           carried_from: previous?.generated_at || null };
}

// Aggregate-safe record of one refresh attempt, persisted in the
// DO separately from the served list. This is the fix for the
// silent-failure mode: previously diagnostics lived only inside
// a successfully stored payload, so an empty/failed/thin refresh
// left /status.json showing the previous attempt (or nothing)
// and there was no way to tell "found none" from "never ran".
const PROXY_ATTEMPT_OUTCOMES = new Set([
  "stored", "kept_previous_empty", "skipped_fresh_list",
  "store_failed", "error", "live_stored", "live_empty",
  "live_store_failed"]);
export function sanitizeProxyAttempt(raw) {
  if (!raw || typeof raw !== "object") return null;
  const num = (v) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? Math.round(n) : null;
  };
  const counts = (obj, allowed) => {
    const out = {};
    for (const [k, v] of Object.entries(obj || {})) {
      if (allowed && !allowed.has(k)) continue;
      if (!/^[a-z0-9_]{1,40}$/i.test(k)) continue;
      const n = num(v);
      if (n != null) out[k] = n;
    }
    return out;
  };
  const channelFetch = {};
  for (const [ch, d] of Object.entries(raw.channel_fetch || {})) {
    if (!(PROXY_CHANNELS.includes(ch) || PROXY_LIST_SOURCES.some((x) => x.id === ch)) || !d) continue;
    channelFetch[ch] = {
      count: num(d.count) || 0, pages_ok: num(d.pages_ok) || 0,
      http_errors: num(d.http_errors) || 0,
      fetch_errors: num(d.fetch_errors) || 0,
      empty_pages: num(d.empty_pages) || 0 };
  }
  const at = Date.parse(raw.at || "");
  return {
    at: Number.isFinite(at) ? new Date(at).toISOString()
                             : new Date().toISOString(),
    outcome: PROXY_ATTEMPT_OUTCOMES.has(raw.outcome)
      ? raw.outcome : "error",
    // Error class name only; messages can embed URLs/hosts.
    error: /^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(raw.error || "")
      ? raw.error : null,
    candidates: num(raw.candidates),
    channel_counts: counts(raw.channel_counts,
                           new Set([...PROXY_CHANNELS, ...PROXY_LIST_SOURCES.map((x) => x.id)])),
    channel_fetch: channelFetch,
    tested: num(raw.tested), passing: num(raw.passing),
    unavailable: num(raw.unavailable),
    diagnostics: counts(raw.diagnostics),
    probe_spent: num(raw.probe_spent),
    probe_budget: num(raw.probe_budget),
    probe_aborted: Boolean(raw.probe_aborted),
    scope: ["eyeball", "any"].includes(raw.scope) ? raw.scope : null,
    rate_limited: Boolean(raw.rate_limited),
    fresh_count: num(raw.fresh_count),
    carried_count: num(raw.carried_count),
    stored_count: num(raw.stored_count),
    previous_count: num(raw.previous_count),
  };
}
export function proxyAttemptFromPayload(payload, outcome, extra = {}) {
  return sanitizeProxyAttempt({
    at: new Date().toISOString(), outcome,
    candidates: payload?.candidates,
    channel_counts: payload?.channel_counts,
    channel_fetch: payload?.channel_fetch,
    tested: payload?.tested, passing: payload?.passing,
    unavailable: payload?.unavailable,
    diagnostics: payload?.diagnostics,
    probe_spent: payload?.probe_spent,
    probe_budget: payload?.probe_budget,
    probe_aborted: payload?.probe_aborted,
    scope: payload?.scope,
    rate_limited: payload?.rateLimited,
    fresh_count: payload?.fresh_count
      ?? (payload?.items || []).filter((p) => p?.link && !p.carried).length,
    carried_count: payload?.carried_count,
    stored_count: (payload?.items || []).length,
    ...extra,
  });
}

let proxyRefreshInFlight = null;
export async function refreshProxies(fetchImpl = fetch, opts = {}) {
  // Cron + stale-background + live-press refreshes must not run
  // duplicate Globalping batches concurrently.
  if (proxyRefreshInFlight?.fetchImpl === fetchImpl) {
    return proxyRefreshInFlight.promise;
  }
  const promise = refreshProxiesOnce(fetchImpl, opts);
  proxyRefreshInFlight = { fetchImpl, promise };
  try { return await promise; }
  finally {
    if (proxyRefreshInFlight?.promise === promise) {
      proxyRefreshInFlight = null;
    }
  }
}
async function refreshProxiesOnce(fetchImpl = fetch, opts = {}) {
  // Count every external fetch of this refresh (channel pages,
  // list, Globalping POSTs/polls) against the free-plan
  // 50-subrequest invocation cap; probing stops at our own
  // lower cap instead of dying on the platform limit.
  const subCounter = { count: 0 };
  const countingFetch = (...args) => {
    subCounter.count += 1;
    return fetchImpl(...args);
  };
  const { entries, channelCounts, channelFetch } =
    await fetchChannelProxies(countingFetch, opts);
  // Re-probe stored winners + the rolling reserve alongside
  // fresh channel posts: confirmed hours/days ago, they are the
  // likeliest passes and keep a thin list recoverable.
  const previousCandidates = [];
  const prevSeen = new Set();
  const reserveFresh = (opts.reserve || []).filter((item) => {
    const at = Date.parse(item?.seen_at || item?.confirmed_at || "");
    return !Number.isFinite(at)
      || Date.now() - at <= PROXY_RESERVE_CANDIDATE_MS;
  });
  for (const item of [...(opts.previous?.items || []),
                      ...reserveFresh]) {
    const parsed = extractProxyLinks(item?.link || "",
                                     item?.channel || "unknown")[0];
    if (!parsed) continue;
    const key = `${parsed.server.toLowerCase()}:${parsed.port}`;
    if (prevSeen.has(key)) continue;
    prevSeen.add(key);
    previousCandidates.push({ ...parsed, previous: true });
    // Cap re-probed previous/reserve candidates: with ~12
    // candidates testable per invocation, an uncapped previous
    // list would crowd out fresh channel posts entirely.
    if (previousCandidates.length >= 20) break;
  }
  // A fresh channel post of a previous/reserve endpoint must not
  // displace the previous copy in candidate dedup (losing the
  // previous flag/priority) or be probed as a second candidate.
  const freshEntries = entries.map((entry) => ({
    ...entry,
    items: (entry.items || []).filter((item) =>
      !prevSeen.has(`${String(item.server).toLowerCase()}:${item.port}`)),
  }));
  const candidates = balancedProxyCandidates([
    { channel: "__previous", items: previousCandidates },
    ...freshEntries]);
  const result = candidates.length
    ? await testProxiesFromIran(candidates, countingFetch, {
        ...opts,
        subrequestCounter: subCounter,
        subrequestLimit: opts.subrequestLimit
          ?? PROXY_SUBREQUEST_LIMIT,
      })
    : { selected: [], tested: 0, passing: 0, rateLimited: false,
        unavailable: 0, diagnostics: {}, spent: 0, budget: 0 };
  const fresh = {
    generated_at: new Date().toISOString(),
    items: result.selected.map((p) => ({
      channel: p.channel, link: p.link, iranScope: p.iranScope,
      tcp: p.tcp, tcp2: p.tcp2 || null, tls: p.tls || null,
      score: p.score, previous: Boolean(p.previous), carried: false,
    })),
    tested: result.tested, passing: result.passing,
    rateLimited: result.rateLimited,
    unavailable: result.unavailable || 0,
    diagnostics: { ...(result.diagnostics || {}),
                   subrequests: subCounter.count },
    channel_counts: channelCounts,
    channel_fetch: channelFetch,
    candidates: candidates.length,
    scope: result.scope || null,
    probe_spent: result.spent || 0, probe_budget: result.budget || 0,
    probe_aborted: Boolean(result.aborted),
  };
  return mergeProxyPayloads(fresh, opts.previous, Date.now(),
                            opts.reserve || []);
}

// Durable Object holding the latest precomputed proxy list,
// aggregate feedback counts, and per-user self-test results keyed
// by SHA-256 hash of the Telegram user id (no raw user/chat IDs,
// hosts or credentials are stored).
export class ProxyStore {
  constructor(state) { this.state = state; this.queue = Promise.resolve(); }
  async fetch(request) {
    const run = () => this.handle(request);
    const result = this.queue.then(run, run);
    this.queue = result.then(() => {}, () => {});
    return result;
  }
  async recordAttempt(raw) {
    const attempt = sanitizeProxyAttempt(raw);
    if (!attempt) return null;
    await this.state.storage.put("proxy_last_attempt", attempt);
    // A skipped cron must not mask the last real refresh's
    // diagnostics; keep both.
    if (attempt.outcome !== "skipped_fresh_list") {
      await this.state.storage.put("proxy_last_refresh", attempt);
    }
    return attempt;
  }
  async updateReserve(merged, previous) {
    const now = Date.now();
    const byKey = new Map();
    for (const item of (await this.state.storage.get(
        "proxy_reserve")) || []) {
      if (item?.link) byKey.set(proxyItemKey(item), item);
    }
    for (const item of merged.items || []) {
      if (!item?.link) continue;
      const key = proxyItemKey(item);
      const old = byKey.get(key);
      // Only fresh-confirmed items refresh seen_at; carried
      // items keep their original confirmation time so the
      // 48h carry / 7d candidate windows honestly expire.
      const seenAt = item.carried
        ? (item.confirmed_at || old?.seen_at
           || previous?.generated_at
           || new Date(now).toISOString())
        : new Date(now).toISOString();
      byKey.set(key, { link: item.link, channel: item.channel,
        iranScope: item.iranScope, tcp: item.tcp || null,
        tcp2: item.tcp2 || null, tls: item.tls || null,
        seen_at: seenAt });
    }
    const reserve = [...byKey.values()]
      .filter((i) => now - (Date.parse(i.seen_at || "") || 0)
                     <= PROXY_RESERVE_CANDIDATE_MS)
      .sort((a, b) => Date.parse(b.seen_at) - Date.parse(a.seen_at))
      .slice(0, PROXY_RESERVE_MAX);
    await this.state.storage.put("proxy_reserve", reserve);
    return reserve;
  }
  // Seed/top up the reserve from the currently stored list.
  // A list stored before the reserve existed (or only ever kept
  // through kept_previous_empty refreshes, which never called
  // updateReserve) left reserve at 0 forever (live 2026-12-27),
  // so carry recovery and reserve re-probing had nothing to work
  // with. Existing reserve entries keep their seen_at; seeded
  // items use their confirmation time (confirmed_at, else the
  // stored list's generated_at) so the 48h/7d windows stay
  // honest. Idempotent; called on reserve/status reads and on
  // the kept-previous PUT path.
  async seedReserveFromStored() {
    const stored = await this.state.storage.get("latest");
    const existing = (await this.state.storage.get(
      "proxy_reserve")) || [];
    if (!stored?.items?.length) return existing;
    const now = Date.now();
    const byKey = new Map();
    for (const item of existing) {
      if (item?.link) byKey.set(proxyItemKey(item), item);
    }
    let changed = false;
    for (const item of stored.items) {
      if (!item?.link) continue;
      const key = proxyItemKey(item);
      if (byKey.has(key)) continue;
      const seenAt = item.confirmed_at || stored.generated_at
        || new Date(now).toISOString();
      byKey.set(key, { link: item.link, channel: item.channel,
        iranScope: item.iranScope, tcp: item.tcp || null,
        tcp2: item.tcp2 || null, tls: item.tls || null,
        seen_at: seenAt });
      changed = true;
    }
    if (!changed) return existing;
    const reserve = [...byKey.values()]
      .filter((i) => {
        const at = Date.parse(i.seen_at || "");
        return !Number.isFinite(at)
          || now - at <= PROXY_RESERVE_CANDIDATE_MS;
      })
      .sort((a, b) => (Date.parse(b.seen_at) || 0)
                      - (Date.parse(a.seen_at) || 0))
      .slice(0, PROXY_RESERVE_MAX);
    await this.state.storage.put("proxy_reserve", reserve);
    return reserve;
  }
  async handle(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "POST" && path.endsWith("/attempt")) {
      let body;
      try { body = await request.json(); }
      catch { return Response.json({ ok: false }, { status: 400 }); }
      const attempt = await this.recordAttempt(body);
      return Response.json({ ok: Boolean(attempt), attempt });
    }
    if (path.endsWith("/reserve")) {
      const items = await this.seedReserveFromStored();
      return Response.json({ ok: true, items });
    }
    if (request.method === "PUT" && path.endsWith("/latest")) {
      const payload = await request.json();
      // Atomic (queue-serialized) never-shrink guard: a thinner
      // refresh merges with the stored list + reserve (fresh
      // first, carried fill, <=48h) instead of replacing it,
      // even when two isolates refresh concurrently.
      const existing = await this.state.storage.get("latest");
      const reserve = (await this.state.storage.get(
        "proxy_reserve")) || [];
      const hasDiagnostics = payload?.tested != null
        || payload?.diagnostics || payload?.channel_counts;
      const merged = mergeProxyPayloads(payload, existing,
                                        Date.now(), reserve);
      // Empty merge (no fresh winners, incl. a payload of only
      // expired carried items) keeps the stored list untouched.
      if (existing?.items?.length && !merged.items.length) {
        await this.seedReserveFromStored();
        if (hasDiagnostics) {
          await this.recordAttempt(proxyAttemptFromPayload(
            payload, "kept_previous_empty",
            { stored_count: existing.items.length,
              previous_count: existing.items.length }));
        }
        return Response.json({ ok: true, kept_previous: true,
          count: existing.items.length });
      }
      await this.state.storage.put("latest", merged);
      await this.updateReserve(merged, existing);
      if (hasDiagnostics) {
        await this.recordAttempt(proxyAttemptFromPayload(
          merged, "stored",
          { previous_count: existing?.items?.length || 0 }));
      }
      return Response.json({ ok: true, count: merged.items.length,
        fresh_count: merged.fresh_count,
        carried_count: merged.carried_count,
        kept_previous: merged.carried_count > 0 });
    }
    if (request.method === "POST" && path.endsWith("/feedback")) {
      const { listType, pattern, verdict, dedupe_key } = await request.json();
      if (!["config", "proxy"].includes(listType)
          || !FEEDBACK_PATTERNS.has(pattern)
          || !["ok", "bad"].includes(verdict)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      if (dedupe_key) {
        const seen = (await this.state.storage.get("feedback_seen")) || [];
        if (seen.includes(dedupe_key)) {
          return Response.json({ ok: true, duplicate: true });
        }
        seen.push(dedupe_key);
        await this.state.storage.put("feedback_seen", seen.slice(-500));
      }
      const feedback = (await this.state.storage.get("feedback")) || {};
      const key = `${listType}:${pattern}`;
      feedback[key] = feedback[key] || { ok: 0, bad: 0 };
      feedback[key][verdict] += 1;
      await this.state.storage.put("feedback", feedback);
      return Response.json({ ok: true, counts: feedback[key] });
    }
    if (request.method === "POST" && path.endsWith("/browser-report")) {
      let body;
      try { body = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
      const reports = Array.isArray(body?.reports) ? body.reports.slice(0, 500) : [];
      const asn = String(body?.asn || "unknown").slice(0, 16);
      const userHash = String(body?.user_hash || "");
      // Idempotency: the page retries a chunk whose response was
      // lost after this store applied it. Re-applying is not
      // harmless -- aggregate/tested counts double and an
      // unrefined failure demotes twice (deleting a pass).
      const reportId = /^[A-Za-z0-9_-]{8,64}$/
        .test(String(body?.report_id || ""))
        ? String(body.report_id) : "";
      const reportKey = reportId
        ? `${/^[0-9a-f]{64}$/.test(userHash) ? userHash : "anon"}:${reportId}`
        : "";
      if (reportKey) {
        const seen = (await this.state.storage.get(
          "browser_report_ids")) || [];
        if (seen.includes(reportKey)) {
          const stored = /^[0-9a-f]{64}$/.test(userHash)
            ? await this.state.storage.get(`user:${userHash}`) : null;
          return Response.json({ ok: true, recorded: 0,
            duplicate: true,
            stored_user: Boolean(stored),
            stored_count: stored?.top?.length || 0 });
        }
      }
      const agg = (await this.state.storage.get("browser_agg")) || {};
      for (const r of reports) {
        const pattern = FEEDBACK_PATTERNS.has(r?.pattern) ? r.pattern : "unknown";
        const key = `${pattern}|${asn}`;
        agg[key] = agg[key] || { n: 0, ok: 0, ms_total: 0 };
        agg[key].n += 1;
        if (r?.outcome === "ok") {
          agg[key].ok += 1;
          agg[key].ms_total += Math.min(10000, Number(r.ms) || 0);
          const ev = r?.evidence === "answered" ? "answered" : "tls";
          agg[key][ev] = (agg[key][ev] || 0) + 1;
        }
      }
      // Bound the aggregate value (DO storage values are capped):
      // keep the 1000 highest-volume pattern|ASN buckets.
      const aggKeys = Object.keys(agg);
      if (aggKeys.length > 1000) {
        aggKeys.sort((a, b) => (agg[b].n || 0) - (agg[a].n || 0));
        for (const k of aggKeys.slice(1000)) delete agg[k];
      }
      await this.state.storage.put("browser_agg", agg);
      // Per-user results, keyed only by the SHA-256 hash of the
      // Telegram user id (computed in the Worker, salted with the
      // webhook secret). Raw user ids never reach storage.
      let storedUser = false;
      if (/^[0-9a-f]{64}$/.test(userHash) && reports.length) {
        const prev = await this.state.storage.get(`user:${userHash}`);
        const now = Date.now();
        const cutoff = now - 14 * 24 * 3600 * 1000;
        const byId = new Map();
        for (const t of (prev?.top || [])) {
          // Legacy entries without ts age from the last update,
          // not from "now" on every report (never expiring).
          const prevTs = t.ts || Date.parse(prev?.updated_at || "") || now;
          if (prevTs < cutoff || !t.id) continue;
          byId.set(t.id, { ...t, ts: prevTs,
            score: storedScore(t),
            evidence: t.evidence || "legacy" });
        }
        for (const r of reports) {
          const id = String(r?.id || "");
          if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) continue;
          if (r?.outcome === "ok") {
            const pattern = FEEDBACK_PATTERNS.has(r?.pattern)
              ? r.pattern : "unknown";
            const summary = scoreProbeSummary(pattern, r);
            if (!summary.pass) continue;
            const cfg = String(r?.config || "");
            const old = byId.get(id);
            const hasCfg = cfg && cfg.length <= 2048
              && !/[\r\n]/.test(cfg)
              && /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//.test(cfg);
            // Latest evidence wins: keeping the best-ever ms let
            // one fast reject (or one lucky sample) pin a weak
            // config at the top for 14 days.
            byId.set(id, { id, ms: summary.ms, score: summary.score,
              evidence: summary.evidence, jitter: summary.jitter,
              loss: summary.loss, successes: summary.successes,
              refined: summary.refined, pattern, fails: 0, ts: now,
              scanner_alive: Boolean(r?.scanner_alive),
              youtube_ok: Boolean(r?.youtube_ok),
              https_ok: Boolean(r?.https_ok),
              quality_band: finiteNumberOrNull(r?.quality_band),
              speed_mbps: finiteNumberOrNull(r?.speed_mbps),
              ...(hasCfg ? { config: cfg,
                    name: String(r?.name || "").slice(0, 60),
                    country: String(r?.country || "").slice(0, 8),
                    type: String(r?.type || "").slice(0, 24) }
                : old?.config ? { config: old.config,
                    name: old.name || "", country: old.country || "",
                    type: old.type || "" } : {}) });
          } else if (byId.has(id)) {
            // A failed retest must demote/remove the stored pass,
            // or dead configs accumulate. A refined failure is
            // authoritative; a single discovery failure demotes
            // (+300, no ts refresh) and a second one removes.
            if (r?.refined) { byId.delete(id); continue; }
            const cur = byId.get(id);
            const fails = (Number(cur.fails) || 0) + 1;
            if (fails >= 2) byId.delete(id);
            else byId.set(id, { ...cur, fails,
              score: storedScore(cur) + 300 });
          }
        }
        let top = [...byId.values()]
          .sort(comparePersonal).slice(0, 200);
        // DO storage values are size-capped (~128KB); long configs
        // x200 can exceed it and fail the whole report. Trim the
        // slowest entries to stay safely under.
        let size = 0;
        top = top.filter((t) => {
          size += JSON.stringify(t).length + 1;
          return size <= 100000;
        });
        await this.state.storage.put(`user:${userHash}`, {
          updated_at: new Date().toISOString(), asn, top,
          tested: (prev?.tested || 0) + reports.length,
          ok_count: top.length,
        });
        storedUser = true;
      }
      const storedCount = storedUser
        ? (await this.state.storage.get(`user:${userHash}`))?.top?.length || 0 : 0;
      if (reportKey) {
        const seen = (await this.state.storage.get(
          "browser_report_ids")) || [];
        seen.push(reportKey);
        await this.state.storage.put(
          "browser_report_ids", seen.slice(-300));
      }
      return Response.json({ ok: true, recorded: reports.length,
                             stored_user: storedUser, stored_count: storedCount });
    }
    if (request.method === "POST" && path.endsWith("/user-results")) {
      // Internal only: reachable solely through the DO stub from
      // this Worker, never routed from the public fetch handler.
      let body;
      try { body = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
      const userHash = String(body?.user_hash || "");
      if (!/^[0-9a-f]{64}$/.test(userHash)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const result = await this.state.storage.get(`user:${userHash}`);
      if (!result) return Response.json({ ok: false }, { status: 404 });
      return Response.json({ ok: true, result });
    }
    if (request.method === "POST" && path.endsWith("/personal-sub")) {
      // Internal only: revocable personal-sub version + rate limit.
      let body;
      try { body = await request.json(); }
      catch { return Response.json({ ok: false }, { status: 400 }); }
      const userHash = String(body?.user_hash || "");
      if (!/^[0-9a-f]{64}$/.test(userHash)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const key = `psub:${userHash}`;
      const cur = (await this.state.storage.get(key))
        || { version: 1, hits: [] };
      if (body?.action === "revoke") {
        cur.version = (Number(cur.version) || 1) + 1;
        cur.hits = [];
        await this.state.storage.put(key, cur);
        return Response.json({ ok: true, version: cur.version });
      }
      if (body?.action === "hit") {
        const now = Date.now();
        cur.hits = (cur.hits || []).filter((t) => now - t < 60000);
        if (cur.hits.length >= 20) {
          return Response.json({ ok: false, limited: true,
            version: cur.version, retry_after: 60 }, { status: 429 });
        }
        cur.hits.push(now);
        await this.state.storage.put(key, cur);
        return Response.json({ ok: true, version: cur.version });
      }
      return Response.json({ ok: true, version: cur.version || 1 });
    }
    if (request.method === "POST" && path.endsWith("/bot-user")) {
      // Internal only (DO stub): admin user registry. Never
      // included in /status or publicStatus.
      let body;
      try { body = await request.json(); }
      catch { return Response.json({ ok: false }, { status: 400 }); }
      const rec = sanitizeBotUser(body?.user, body?.action, body?.at);
      if (!rec) return Response.json({ ok: false }, { status: 400 });
      const users = (await this.state.storage.get("bot_users")) || {};
      const old = users[rec.id];
      users[rec.id] = { id: rec.id, first_name: rec.first_name,
        last_name: rec.last_name, username: rec.username,
        first_seen: old?.first_seen || rec.at, last_seen: rec.at,
        last_action: rec.action, count: (Number(old?.count) || 0) + 1 };
      const entries = Object.values(users)
        .sort((a, b) => String(b.last_seen).localeCompare(
          String(a.last_seen))).slice(0, 500);
      await this.state.storage.put("bot_users",
        Object.fromEntries(entries.map((u) => [u.id, u])));
      return Response.json({ ok: true, count: entries.length });
    }
    if (path.endsWith("/bot-users")) {
      const users = (await this.state.storage.get("bot_users")) || {};
      return Response.json({ ok: true, users: Object.values(users) });
    }
    if (request.method === "POST" && path.endsWith("/broadcast-state")) {
      // Internal only (DO stub): per-broadcast delivery ledger so a
      // retried broadcast never messages the same user twice.
      let body;
      try { body = await request.json(); }
      catch { return Response.json({ ok: false }, { status: 400 }); }
      const id = String(body?.id || "");
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(id)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const key = `broadcast:${id}`;
      const cur = (await this.state.storage.get(key))
        || { sent: [], failed: [] };
      if (body?.action === "record") {
        const clean = (v) => (Array.isArray(v) ? v : [])
          .map(String).filter((x) => /^\d+$/.test(x));
        cur.sent = [...new Set([...(cur.sent || []), ...clean(body.sent)])];
        cur.failed = [...new Set([...(cur.failed || []),
          ...clean(body.failed)])]
          .filter((x) => !cur.sent.includes(x));
        cur.updated_at = new Date().toISOString();
        await this.state.storage.put(key, cur);
      }
      return Response.json({ ok: true, sent: cur.sent || [],
                             failed: cur.failed || [] });
    }
    if (request.method === "POST" && path.endsWith("/admin-id")) {
      let body;
      try { body = await request.json(); }
      catch { return Response.json({ ok: false }, { status: 400 }); }
      const chatId = String(body?.chat_id ?? "");
      if (!/^-?\d+$/.test(chatId)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      await this.state.storage.put("admin_chat_id", chatId);
      return Response.json({ ok: true });
    }
    if (path.endsWith("/admin-id")) {
      return Response.json({ ok: true,
        admin_chat_id: (await this.state.storage.get(
          "admin_chat_id")) || "" });
    }
    if (path.endsWith("/status")) {
      const payload = await this.state.storage.get("latest");
      const reserve = await this.seedReserveFromStored();
      const feedback = (await this.state.storage.get("feedback")) || {};
      const channels = {};
      for (const item of payload?.items || []) {
        channels[item.channel] = (channels[item.channel] || 0) + 1;
      }
      return Response.json({
        ok: true,
        proxy_count: payload?.items?.length || 0,
        proxy_generated_at: payload?.generated_at || null,
        proxy_channels: channels,
        proxy_tested: payload?.tested ?? null,
        proxy_passing: payload?.passing ?? null,
        proxy_unavailable: payload?.unavailable ?? null,
        proxy_rate_limited: payload?.rateLimited ?? null,
        proxy_diagnostics: payload?.diagnostics || {},
        proxy_channel_counts: payload?.channel_counts || {},
        proxy_fresh_count: payload?.fresh_count ?? null,
        proxy_carried_count: payload?.carried_count ?? null,
        proxy_probe_spent: payload?.probe_spent ?? null,
        proxy_probe_budget: payload?.probe_budget ?? null,
        proxy_probe_aborted: payload?.probe_aborted ?? null,
        proxy_candidates: payload?.candidates ?? null,
        proxy_channel_fetch: payload?.channel_fetch || {},
        proxy_last_attempt: sanitizeProxyAttempt(
          await this.state.storage.get("proxy_last_attempt")),
        proxy_last_refresh: sanitizeProxyAttempt(
          await this.state.storage.get("proxy_last_refresh")),
        proxy_reserve_count: reserve.length,
        feedback,
        browser_agg: (await this.state.storage.get("browser_agg")) || {},
      });
    }
    const payload = await this.state.storage.get("latest");
    if (!payload) return Response.json({ ok: false }, { status: 404 });
    return Response.json(payload);
  }
}

function proxyStoreStub(env) {
  if (!env.PROXY_STORE) return null;
  return env.PROXY_STORE.get(env.PROXY_STORE.idFromName("latest"));
}

export async function getStoredProxies(env) {
  const stub = proxyStoreStub(env);
  if (stub) {
    try {
      const res = await stub.fetch("https://proxy-store/latest");
      if (res.ok) return await res.json();
    } catch { /* fall through to seed */ }
  }
  return SEED_PROXIES;
}

export async function storeProxies(env, payload) {
  const stub = proxyStoreStub(env);
  if (!stub || !payload?.items?.length) return false;
  try {
    const res = await stub.fetch("https://proxy-store/latest", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    return res.ok;
  } catch { return false; }
}

export async function recordFeedback(env, feedback) {
  const stub = proxyStoreStub(env);
  if (!stub) return false;
  try {
    const res = await stub.fetch("https://proxy-store/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(feedback),
    });
    return res.ok;
  } catch { return false; }
}

export async function getStoreStatus(env) {
  const stub = proxyStoreStub(env);
  if (!stub) return null;
  try {
    const res = await stub.fetch("https://proxy-store/status");
    return res.ok ? await res.json() : null;
  } catch { return null; }
}

export async function recordBotUser(env, from, action) {
  const stub = proxyStoreStub(env);
  if (!stub || !from?.id) return false;
  try {
    const res = await stub.fetch("https://proxy-store/bot-user", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ user: from, action,
        at: new Date().toISOString() }) });
    return res.ok;
  } catch { return false; }
}
export async function getBotUsers(env) {
  const stub = proxyStoreStub(env);
  if (!stub) return [];
  try {
    const res = await stub.fetch("https://proxy-store/bot-users");
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data?.users) ? data.users : [];
  } catch { return []; }
}
async function broadcastLedger(env, id, record = null) {
  const stub = proxyStoreStub(env);
  if (!stub) return { sent: [], failed: [] };
  try {
    const res = await stub.fetch("https://proxy-store/broadcast-state", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ id, ...(record
        ? { action: "record", ...record } : {}) }) });
    if (!res.ok) return { sent: [], failed: [] };
    const data = await res.json();
    return { sent: Array.isArray(data?.sent) ? data.sent.map(String) : [],
             failed: Array.isArray(data?.failed)
               ? data.failed.map(String) : [] };
  } catch { return { sent: [], failed: [] }; }
}

// Owner broadcast to every recorded bot user, plus the owner
// even if the registry somehow has no row for them. Telegram
// allows roughly 30 messages/second in bulk; stay under it with
// batches of 20 and a pause between batches (telegram() also
// waits out a 429 retry_after). Delivery is recorded per
// broadcast id in the DO after every batch. Re-running the same
// id skips everyone already sent to (never a duplicate) but
// retries recorded failures, so a transient failure on the first
// attempt does not silently drop that user forever.
export async function broadcastToUsers(env, text, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const sleepImpl = opts.sleepImpl || sleep;
  const batchSize = Math.max(1, Math.min(25, opts.batchSize || 20));
  const delayMs = opts.delayMs ?? 1100;
  const id = String(opts.id || `b-${Date.now()}`);
  const users = opts.users || await getBotUsers(env);
  const ownerId = configuredAdminId(env)
    || await getStoredAdminId(env).catch(() => "");
  const ids = [...new Set([...(Array.isArray(users) ? users : [])
    .map((u) => String(u?.id ?? u ?? "")), String(ownerId || "")]
    .filter((x) => /^\d+$/.test(x)))];
  const ledger = await broadcastLedger(env, id);
  const alreadySent = new Set(ledger.sent);
  const todo = ids.filter((x) => !alreadySent.has(x));
  let sent = 0, failed = 0;
  for (let i = 0; i < todo.length; i += batchSize) {
    const batch = todo.slice(i, i + batchSize);
    const results = await Promise.all(batch.map(async (chatId) => {
      try {
        await telegram(env, "sendMessage", {
          chat_id: Number(chatId), text, parse_mode: "HTML",
          disable_web_page_preview: true,
          reply_markup: await replyKeyboardForUser(
            env, Number(chatId), Number(chatId)),
        }, fetchImpl);
        return { chatId, ok: true };
      } catch { return { chatId, ok: false }; }
    }));
    const okIds = results.filter((r) => r.ok).map((r) => r.chatId);
    const badIds = results.filter((r) => !r.ok).map((r) => r.chatId);
    sent += okIds.length; failed += badIds.length;
    await broadcastLedger(env, id, { sent: okIds, failed: badIds });
    if (i + batchSize < todo.length && delayMs > 0) {
      await sleepImpl(delayMs);
    }
  }
  return { ok: true, id, total: ids.length,
           already: ids.length - todo.length,
           retried_failed: todo.filter(
             (x) => ledger.failed.includes(x)).length,
           sent, failed };
}
export async function getStoredAdminId(env) {
  if (configuredAdminId(env)) return configuredAdminId(env);
  const stub = proxyStoreStub(env);
  if (!stub) return "";
  try {
    const res = await stub.fetch("https://proxy-store/admin-id");
    if (!res.ok) return "";
    return String((await res.json())?.admin_chat_id || "");
  } catch { return ""; }
}
export async function setStoredAdminId(env, chatId) {
  const stub = proxyStoreStub(env);
  if (!stub) return false;
  try {
    const res = await stub.fetch("https://proxy-store/admin-id", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ chat_id: String(chatId) }) });
    return res.ok;
  } catch { return false; }
}
export async function recordProxyAttempt(env, attempt) {
  const stub = proxyStoreStub(env);
  if (!stub || !attempt) return false;
  try {
    const res = await stub.fetch("https://proxy-store/attempt", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(attempt),
    });
    return res.ok;
  } catch { return false; }
}

export async function getProxyReserve(env) {
  const stub = proxyStoreStub(env);
  if (!stub) return [];
  try {
    const res = await stub.fetch("https://proxy-store/reserve");
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data?.items)
      ? data.items.filter((i) => i?.link) : [];
  } catch { return []; }
}

const textEncoder = new TextEncoder();
function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmacSha256(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
}

export async function hashUserId(userId, salt = "") {
  const digest = await crypto.subtle.digest(
    "SHA-256", textEncoder.encode(`${salt}:${userId}`));
  return bytesToHex(digest);
}

function timingSafeEqualStr(a, b) {
  const x = String(a || ""), y = String(b || "");
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  }
  return diff === 0;
}

export async function personalSubState(env, userHash, action = "get") {
  const stub = proxyStoreStub(env);
  if (!stub) return { ok: true, version: 1, limited: false };
  try {
    const res = await stub.fetch("https://proxy-store/personal-sub", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ user_hash: userHash, action }) });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, version: Number(data?.version) || 1,
             limited: Boolean(data?.limited),
             retry_after: Number(data?.retry_after) || 60 };
  } catch { return { ok: true, version: 1, limited: false }; }
}
export async function personalSubToken(env, userHash, exp, version = 1) {
  if (!env.TELEGRAM_WEBHOOK_SECRET) return "";
  const v = Math.max(1, Number(version) || 1);
  const sig = bytesToHex(await hmacSha256(
    textEncoder.encode(env.TELEGRAM_WEBHOOK_SECRET),
    `mine:${userHash}:${exp}:v${v}`));
  return `${userHash}.${exp}.${v}.${sig}`;
}
export async function verifyPersonalSubTokenFull(env, token) {
  if (!env.TELEGRAM_WEBHOOK_SECRET) return null;
  const raw = String(token || "");
  let m = /^([0-9a-f]{64})\.(\d{10})\.(\d{1,6})\.([0-9a-f]{64})$/.exec(raw);
  if (m) {
    if (Number(m[2]) < Date.now() / 1000) return null;
    return timingSafeEqualStr(
      await personalSubToken(env, m[1], m[2], m[3]), raw)
      ? { userHash: m[1], version: Number(m[3]) } : null;
  }
  // Legacy 3-part tokens count as version 1, so one revoke kills them.
  m = /^([0-9a-f]{64})\.(\d{10})\.([0-9a-f]{64})$/.exec(raw);
  if (!m || Number(m[2]) < Date.now() / 1000) return null;
  const sig = bytesToHex(await hmacSha256(
    textEncoder.encode(env.TELEGRAM_WEBHOOK_SECRET),
    `mine:${m[1]}:${m[2]}`));
  return timingSafeEqualStr(sig, m[3])
    ? { userHash: m[1], version: 1 } : null;
}
export async function verifyPersonalSubToken(env, token) {
  return (await verifyPersonalSubTokenFull(env, token))?.userHash || null;
}
export async function issuePersonalSubUrl(env, userHash) {
  const exp = Math.floor(Date.now() / 1000) + 30 * 24 * 3600;
  const { version } = await personalSubState(env, userHash, "get");
  const token = await personalSubToken(env, userHash, exp, version);
  return token ? subUrl(env, `mine/${token}`) : "";
}
// Signed personal-test session token issued by the bot in the
// WebApp URL. Reply-keyboard WebApp buttons do not reliably carry
// initData user identity, so identity must not depend on it alone.
export async function testSessionToken(env, userHash, exp) {
  if (!env.TELEGRAM_WEBHOOK_SECRET) return "";
  const sig = bytesToHex(await hmacSha256(
    textEncoder.encode(env.TELEGRAM_WEBHOOK_SECRET),
    `test:${userHash}:${exp}`));
  return `${userHash}.${exp}.${sig}`;
}
export async function verifyTestSessionToken(env, token) {
  if (!env.TELEGRAM_WEBHOOK_SECRET) return null;
  const m = /^([0-9a-f]{64})\.(\d{10})\.([0-9a-f]{64})$/.exec(String(token || ""));
  if (!m || Number(m[2]) < Date.now() / 1000) return null;
  return timingSafeEqualStr(await testSessionToken(env, m[1], m[2]), token)
    ? m[1] : null;
}

// Validate Telegram WebApp initData (HMAC with the "WebAppData"
// secret derivation). Returns { userId, authDate } or null.
export async function validateTelegramInitData(initData, botToken,
                                               nowSec = Date.now() / 1000) {
  if (!initData || !botToken) return null;
  let params;
  try { params = new URLSearchParams(String(initData)); } catch { return null; }
  const hash = params.get("hash") || "";
  if (!/^[0-9a-f]{64}$/i.test(hash)) return null;
  params.delete("hash");
  const dataCheck = [...params.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`).join("\n");
  const secret = await hmacSha256(textEncoder.encode("WebAppData"), botToken);
  const expected = bytesToHex(await hmacSha256(secret, dataCheck));
  let diff = expected.length ^ hash.length;
  const given = hash.toLowerCase();
  for (let i = 0; i < expected.length; i += 1) {
    diff |= expected.charCodeAt(i) ^ given.charCodeAt(i);
  }
  if (diff !== 0) return null;
  const authDate = Number(params.get("auth_date") || 0);
  if (!authDate || nowSec - authDate > 7 * 24 * 3600
      || authDate - nowSec > 3600) return null;
  try {
    const user = JSON.parse(params.get("user") || "{}");
    if (!user?.id) return null;
    return { userId: user.id, authDate };
  } catch { return null; }
}

export async function getUserResults(env, userHash) {
  const stub = proxyStoreStub(env);
  if (!stub) return null;
  try {
    const res = await stub.fetch("https://proxy-store/user-results", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ user_hash: userHash }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data?.result || null;
  } catch { return null; }
}

// Aggregate-only public status for autonomous health checks:
// proxy count/age, feedback totals per pattern/channel, and
// browser-test results merged by pattern (ASN stripped). No
// hosts, credentials, user/chat IDs or proxy links.
export function publicStatus(storeStatus) {
  const browserByPattern = {};
  for (const [key, agg] of Object.entries(storeStatus?.browser_agg || {})) {
    const pattern = key.split("|")[0];
    if (!FEEDBACK_PATTERNS.has(pattern)) continue;
    const cur = browserByPattern[pattern] || { n: 0, ok: 0 };
    cur.n += Math.max(0, Number(agg.n) || 0);
    cur.ok += Math.max(0, Number(agg.ok) || 0);
    browserByPattern[pattern] = cur;
  }
  // Never pass DO objects through raw: a stored payload that
  // somehow carried a host/link/secret in a count map would
  // otherwise be republished on this unauthenticated endpoint.
  // Reuse the attempt sanitizer for the count-shaped fields and
  // rebuild feedback as pattern/channel -> {ok, bad} counts only.
  const attempt = sanitizeProxyAttempt({
    outcome: "stored",
    diagnostics: storeStatus?.proxy_diagnostics,
    channel_counts: storeStatus?.proxy_channel_counts,
    channel_fetch: storeStatus?.proxy_channel_fetch });
  const channels = {};
  for (const [ch, n] of Object.entries(
      storeStatus?.proxy_channels || {})) {
    if (PROXY_CHANNELS.includes(ch) || PROXY_LIST_SOURCES.some((x) => x.id === ch)) {
      channels[ch] = Math.max(0, Math.round(Number(n) || 0));
    }
  }
  const feedback = {};
  for (const [key, counts] of Object.entries(
      storeStatus?.feedback || {})) {
    if (!/^(config|proxy):[a-z0-9_]{1,40}$/i.test(key)) continue;
    feedback[key] = {
      ok: Math.max(0, Math.round(Number(counts?.ok) || 0)),
      bad: Math.max(0, Math.round(Number(counts?.bad) || 0)) };
  }
  const generatedAt = Date.parse(storeStatus?.proxy_generated_at || "");
  return {
    ok: Boolean(storeStatus),
    store_available: Boolean(storeStatus),
    proxy_count: Math.max(0,
      Math.round(Number(storeStatus?.proxy_count) || 0)),
    proxy_generated_at: Number.isFinite(generatedAt)
      ? new Date(generatedAt).toISOString() : null,
    proxy_channels: channels,
    proxy_tested: storeStatus?.proxy_tested ?? null,
    proxy_passing: storeStatus?.proxy_passing ?? null,
    proxy_unavailable: storeStatus?.proxy_unavailable ?? null,
    proxy_rate_limited: storeStatus?.proxy_rate_limited ?? null,
    proxy_diagnostics: attempt?.diagnostics || {},
    proxy_channel_counts: attempt?.channel_counts || {},
    proxy_fresh_count: storeStatus?.proxy_fresh_count ?? null,
    proxy_carried_count: storeStatus?.proxy_carried_count ?? null,
    proxy_probe_spent: storeStatus?.proxy_probe_spent ?? null,
    proxy_probe_budget: storeStatus?.proxy_probe_budget ?? null,
    proxy_probe_aborted: storeStatus?.proxy_probe_aborted ?? null,
    proxy_candidates: storeStatus?.proxy_candidates ?? null,
    proxy_channel_fetch: attempt?.channel_fetch || {},
    // Last attempt + last real refresh, aggregate only: this is
    // how a thin/stale list is diagnosed from outside (found
    // none vs rate-limited vs channels throttled vs never ran).
    proxy_last_attempt: sanitizeProxyAttempt(
      storeStatus?.proxy_last_attempt),
    proxy_last_refresh: sanitizeProxyAttempt(
      storeStatus?.proxy_last_refresh),
    proxy_reserve_count: storeStatus?.proxy_reserve_count ?? null,
    feedback,
    browser_by_pattern: browserByPattern,
  };
}

export function formatStatusMessage(top10, storeStatus, now = Date.now()) {
  // Payload-derived counts are coerced: this text is sent with
  // parse_mode HTML, so a string count must not inject markup.
  const num = (x) => finiteNumberOrNull(x) ?? 0;
  const lines = ["📊 <b>وضعیت اسکنر</b>"];
  if (top10) {
    lines.push(`⭐ کانفیگ‌های برتر: ${top10.items?.length || 0} — آخرین اسکن: <code>${escapeHtml(top10.generated_at || "نامشخص")}</code>`);
    if (top10.catalog_total) {
      lines.push(`🗂️ کاتالوگ کامل: ${num(top10.catalog_total)} کانفیگ یکتا` +
        (top10.catalog_alive_total != null ? ` — ✅ ${num(top10.catalog_alive_total)} زنده تست‌شده` : ""));
    }
    const tc = top10.type_counts || {};
    const typeLine = CONFIG_TYPES.filter(([k]) => tc[k])
      .map(([k, label]) => `${label}: ${num(tc[k])}`).join(" | ");
    // type_counts/catalog_total are the FULL catalog; the bot
    // lists and GitHub subs carry the embedded, sanitized,
    // deduped slice, so say which is which instead of letting
    // the two totals look like lost configs.
    if (typeLine) lines.push(`🧩 کاتالوگ کامل: ${typeLine}`);
    if (top10.subs && top10.subs.all != null) {
      lines.push(`🔗 ساب گیت‌هاب: همه ${num(top10.subs.all)}، ` +
        `زنده ${num(top10.subs.alive)} کانفیگ قابل وارد کردن` +
        (top10.subs.kept_previous
          ? " (ساب قبلی نگه داشته شد؛ اسکن جدید خیلی کوچیک بود)" : ""));
    }
  } else {
    lines.push("⚠️ کانفیگ‌ها: آخرین اسکن در دسترس نیست؛ بعد از اسکن بعدی دوباره /status رو بزن.");
  }
  if (storeStatus?.proxy_generated_at) {
    const age = proxyAgeText(storeStatus.proxy_generated_at, now);
    lines.push(`🔌 پروکسی‌ها: ${num(storeStatus.proxy_count)}${age ? ` — ${age}` : ""}`);
  } else {
    lines.push("🔌 پروکسی‌ها: هنوز لیست ذخیره‌شده‌ای نیست؛ دکمه «پروکسی» رو بزن تا ساخته بشه.");
  }
  if (storeStatus?.proxy_tested != null) {
    lines.push(`🧪 تست پروکسی: ${num(storeStatus.proxy_tested)} تست، ` +
      `${num(storeStatus.proxy_passing)} قبول، ` +
      `${num(storeStatus.proxy_unavailable)} بدون پاسخ پروب` +
      (storeStatus.proxy_carried_count
        ? `، ${num(storeStatus.proxy_carried_count)} تا از لیست قبلی` : ""));
  }
  const refresh = sanitizeProxyAttempt(
    storeStatus?.proxy_last_refresh);
  if (refresh) {
    const outcomeFa = {
      stored: "ذخیره شد", kept_previous_empty: "هیچی قبول نشد، قبلی موند",
      store_failed: "تست شد ولی ذخیره نشد", error: "خطا",
      live_stored: "تست زنده ذخیره شد", live_empty: "تست زنده خالی بود",
      live_store_failed: "تست زنده ذخیره نشد",
    }[refresh.outcome] || refresh.outcome;
    const diag = Object.entries(refresh.diagnostics || {})
      .sort((a, b) => b[1] - a[1]).slice(0, 4)
      .map(([k, v]) => `${escapeHtml(k)}:${num(v)}`).join("، ");
    const channelTotal = Object.values(refresh.channel_counts || {})
      .reduce((a, b) => a + num(b), 0);
    lines.push(`🧪 آخرین تلاش پروکسی: ${outcomeFa}` +
      (refresh.at ? ` — ${escapeHtml(refresh.at)}` : "") +
      (refresh.candidates != null
        ? ` — کاندید ${num(refresh.candidates)} از ${num(channelTotal)} لینک کانال‌ها` : "") +
      (refresh.tested != null
        ? ` — تست ${num(refresh.tested)}، قبول ${num(refresh.passing)}، بدون پروب ${num(refresh.unavailable)}` : "") +
      (diag ? ` — ${diag}` : "") +
      (refresh.error ? ` — ${escapeHtml(refresh.error)}` : ""));
  } else if (storeStatus) {
    lines.push("🧪 آخرین تلاش پروکسی: هنوز ثبت نشده (بعد از کرون بعدی مشخص می‌شه).");
  }
  const feedback = storeStatus?.feedback || {};
  const totals = { config: { ok: 0, bad: 0 }, proxy: { ok: 0, bad: 0 } };
  for (const [key, counts] of Object.entries(feedback)) {
    const listType = key.split(":")[0];
    if (totals[listType]) {
      totals[listType].ok += num(counts?.ok);
      totals[listType].bad += num(counts?.bad);
    }
  }
  lines.push(`💬 بازخورد کانفیگ: ✅ ${totals.config.ok} / ❌ ${totals.config.bad}`);
  lines.push(`💬 بازخورد پروکسی: ✅ ${totals.proxy.ok} / ❌ ${totals.proxy.bad}`);
  const byPattern = Object.entries(feedback)
    .filter(([, c]) => num(c?.ok) + num(c?.bad) > 0)
    .sort((a, b) => (num(b[1]?.ok) + num(b[1]?.bad)) - (num(a[1]?.ok) + num(a[1]?.bad)))
    .slice(0, 8)
    .map(([key, c]) => `${escapeHtml(key)}: ✅${num(c?.ok)}/❌${num(c?.bad)}`);
  if (byPattern.length) lines.push(byPattern.join("\n"));
  return lines.join("\n");
}

export async function handleScheduled(env, fetchImpl = fetch, opts = {}) {
  const previous = await getStoredProxies(env).catch(() => null);
  const previousCount = previous?.items?.length || 0;
  const prevAgeMs = Date.now() - Date.parse(previous?.generated_at || 0);
  // Hourly cron, adaptive spend: a full list younger than 5.5h
  // needs no new probe budget; a thin list retries next hour when
  // the Globalping hourly budget has reset (instead of waiting
  // 6h with 2 proxies). Every path records an attempt in the DO
  // so /status.json can distinguish skip / empty / error /
  // store-failed instead of silently showing stale diagnostics.
  if (!opts.force && previousCount >= PROXY_MAX
      && prevAgeMs < 5.5 * 60 * 60 * 1000) {
    const attempt = sanitizeProxyAttempt({
      at: new Date().toISOString(), outcome: "skipped_fresh_list",
      previous_count: previousCount, stored_count: previousCount });
    await recordProxyAttempt(env, attempt);
    return { ok: true, count: previousCount, stored: false,
             kept_previous: true, skipped: true, fresh_count: null,
             attempt };
  }
  let payload;
  try {
    const reserve = await getProxyReserve(env);
    payload = await refreshProxies(fetchImpl, {
      previous, reserve, token: env.GLOBALPING_TOKEN || "", ...opts });
  } catch (error) {
    const attempt = sanitizeProxyAttempt({
      at: new Date().toISOString(), outcome: "error",
      error: error?.name || "Error",
      previous_count: previousCount, stored_count: previousCount });
    await recordProxyAttempt(env, attempt);
    return { ok: false, count: previousCount, stored: false,
             kept_previous: previousCount > 0, fresh_count: 0,
             error: attempt.error, attempt };
  }
  if (!payload.items?.length && previousCount) {
    const attempt = proxyAttemptFromPayload(
      payload, "kept_previous_empty",
      { stored_count: previousCount, previous_count: previousCount });
    await recordProxyAttempt(env, attempt);
    return { ok: true, count: previousCount, stored: false,
             kept_previous: true, fresh_count: 0,
             tested: payload.tested, passing: payload.passing,
             unavailable: payload.unavailable,
             rateLimited: payload.rateLimited, attempt };
  }
  const stored = await storeProxies(env, payload);
  // storeProxies false with items means the DO binding/store is
  // unavailable: the refresh worked but nothing persisted, which
  // previously looked exactly like "cron never ran".
  const attempt = proxyAttemptFromPayload(
    payload, stored ? "stored" : "store_failed",
    { previous_count: previousCount,
      stored_count: stored ? payload.items.length : previousCount });
  await recordProxyAttempt(env, attempt);
  return { ok: stored, count: payload.items.length, stored,
           fresh_count: payload.fresh_count ?? payload.items.length,
           carried_count: payload.carried_count || 0,
           tested: payload.tested, passing: payload.passing,
           unavailable: payload.unavailable,
           rateLimited: payload.rateLimited, attempt };
}

// Send a multi-message list without letting one bad chunk (e.g.
// a single config longer than Telegram's 4096-char limit) lose
// every later chunk. All-failed still throws so callers send
// their error message; partial failure gets a short notice.
async function sendMessageList(env, chatId, messages, fetchImpl,
                               markupFor, userId = null) {
  let sent = 0, failed = 0, firstError = null;
  for (let i = 0; i < messages.length; i += 1) {
    try {
      const markup = markupFor ? await markupFor(i) : null;
      await telegram(env, "sendMessage", {
        chat_id: chatId, text: messages[i], parse_mode: "HTML",
        disable_web_page_preview: true,
        ...(markup ? { reply_markup: markup } : {}),
      }, fetchImpl);
      sent += 1;
    } catch (error) {
      failed += 1;
      firstError = firstError || error;
    }
  }
  if (failed && !sent) throw firstError;
  if (failed) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "⚠️ بعضی پیام‌های این لیست ارسال نشدن؛ بقیه بالا اومدن. اگه لازم بود دوباره دکمه رو بزن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl).catch(() => {});
  }
  return { sent, failed };
}

export function proxyPageKeyboard(total, page = 0) {
  const totalPages = Math.max(1, Math.ceil(total / PROXY_PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page | 0), totalPages - 1);
  const row = [];
  if (safePage > 0) row.push({ text: "⬅️ ۱۰ تای قبلی",
    callback_data: `proxy:page:${safePage - 1}` });
  if (safePage < totalPages - 1) row.push({ text: "۱۰ تای بعدی ➡️",
    callback_data: `proxy:page:${safePage + 1}` });
  return row.length ? { inline_keyboard: [row] } : null;
}

async function sendProxyPayload(env, chatId, payload, fetchImpl,
                                userId = null, page = 0, editMessageId = null) {
  const rawItems = payload?.selected || payload?.items || [];
  const items = (Array.isArray(rawItems) ? rawItems : [])
    .filter((p) => p?.link).slice(0, PROXY_MAX);
  const messages = formatProxyMessages({ ...payload, items }, page);
  const markup = proxyPageKeyboard(items.length, page)
    || await replyKeyboardForUser(env, userId, chatId);
  if (editMessageId) {
    await telegram(env, "editMessageText", {
      chat_id: chatId, message_id: editMessageId, text: messages[0],
      parse_mode: "HTML", disable_web_page_preview: true,
      reply_markup: markup,
    }, fetchImpl);
    return { ok: true, action: "proxy", count: items.length, page };
  }
  const { failed } = await sendMessageList(env, chatId, messages, fetchImpl,
    async () => markup, userId);
  return { ok: true, action: "proxy", count: items.length, page, failed };
}

let proxyRefreshStartedAt = 0;
let proxyEmptyAt = 0;
async function sendProxies(env, chatId, fetchImpl, ctx, userId = null) {
  let attemptedLive = false;
  try {
    const stored = await getStoredProxies(env);
    const storedUsable = (stored?.items || []).filter((p) => p?.link);
    if (storedUsable.length) {
      const ageMs = Date.now() - Date.parse(stored.generated_at || 0);
      const stale = !(ageMs < PROXY_STALE_MS)
        || (storedUsable.length < PROXY_MAX && ageMs > PROXY_THIN_STALE_MS);
      if (stale && ctx?.waitUntil
          && Date.now() - proxyRefreshStartedAt > 20 * 60 * 1000) {
        proxyRefreshStartedAt = Date.now();
        // Serve instantly, refresh in the background for next time.
        ctx.waitUntil(handleScheduled(env, fetchImpl).catch(() => {}));
      }
      return await sendProxyPayload(env, chatId, stored, fetchImpl, userId);
    }
    // A recent live test that found nothing must not re-run the
    // ~150s probe batch on every press (spam / rate-limit burn).
    if (Date.now() - proxyEmptyAt < 10 * 60 * 1000) {
      return await sendProxyPayload(env, chatId,
        { items: [], unavailable: 1 }, fetchImpl, userId);
    }
    // Nothing stored yet (first ever press): test live once, store
    // the result, and every later press is instant.
    attemptedLive = true;
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "در حال گرفتن آخرین پروکسی‌ها و تست از ایران…",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    const payload = await refreshProxies(fetchImpl, {
      previous: stored, reserve: await getProxyReserve(env),
      token: env.GLOBALPING_TOKEN || "" });
    if (!payload.items?.length) proxyEmptyAt = Date.now();
    const storedOk = await storeProxies(env, payload)
      .catch(() => false);
    await recordProxyAttempt(env, proxyAttemptFromPayload(
      payload, !payload.items?.length ? "live_empty"
        : storedOk ? "live_stored" : "live_store_failed",
      { previous_count: storedUsable.length }));
    return await sendProxyPayload(env, chatId, payload, fetchImpl, userId);
  } catch (_error) {
    if (attemptedLive) proxyEmptyAt = Date.now();
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم پروکسی‌ها رو بگیرم یا تست کنم. چند دقیقه دیگه دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "proxy_error" };
  }
}

const githubInFlight = new Map();
const fetchImplIds = new WeakMap();
let nextFetchImplId = 1;
function fetchImplId(fetchImpl) {
  if (!fetchImplIds.has(fetchImpl)) {
    fetchImplIds.set(fetchImpl, nextFetchImplId++);
  }
  return fetchImplIds.get(fetchImpl);
}
async function fetchGithubJson(env, filePath, fetchImpl = fetch) {
  // Concurrent button presses / subs / test batches share one
  // GitHub fetch (catalog is ~10MB) instead of stampeding it.
  const key = [fetchImplId(fetchImpl), env.GITHUB_OWNER, env.GITHUB_REPO,
    env.GITHUB_BRANCH || "main", filePath].join("/");
  if (githubInFlight.has(key)) return githubInFlight.get(key);
  const promise = fetchGithubJsonOnce(env, filePath, fetchImpl);
  githubInFlight.set(key, promise);
  try { return await promise; }
  finally {
    if (githubInFlight.get(key) === promise) githubInFlight.delete(key);
  }
}
async function fetchGithubJsonOnce(env, filePath, fetchImpl = fetch) {
  if (!env.GITHUB_OWNER || !env.GITHUB_REPO || !env.GITHUB_TOKEN) {
    throw new Error("GitHub webhook settings are incomplete");
  }
  const response = await fetchWithTimeout(fetchImpl, githubContentsUrl(env, filePath), {
    headers: {
      accept: "application/vnd.github.raw+json",
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      "x-github-api-version": "2022-11-28",
      "user-agent": "iran-config-scanner-webhook",
    },
  }, 20000);
  if (!response.ok) {
    throw new Error(`GitHub fetch failed (${response.status})`);
  }
  return response.json();
}

let top10Cache = { at: 0, payload: null };
async function fetchLatestTop10(env, fetchImpl = fetch) {
  if (fetchImpl === fetch && top10Cache.payload
      && Date.now() - top10Cache.at < 60000) {
    return top10Cache.payload;
  }
  const payload = await fetchGithubJson(
    env, env.TOP10_PATH || "latest_top10.json", fetchImpl);
  if (fetchImpl === fetch) top10Cache = { at: Date.now(), payload };
  return payload;
}

// Speed pool: latest_speed_pool.json first; the scanner also embeds
// the same items in latest_top10.json as .speed_pool (the workflow
// cannot always commit the separate file), then plain .items.
export async function fetchSpeedPool(env, fetchImpl = fetch) {
  try {
    const pool = await fetchGithubJson(
      env, env.SPEED_POOL_PATH || "latest_speed_pool.json", fetchImpl);
    if (Array.isArray(pool?.items) && pool.items.length) return pool;
    if (Array.isArray(pool?.speed_pool) && pool.speed_pool.length) {
      return { generated_at: pool.generated_at, items: pool.speed_pool };
    }
  } catch { /* fall through to latest_top10.json */ }
  const top10 = await fetchLatestTop10(env, fetchImpl);
  if (Array.isArray(top10?.speed_pool) && top10.speed_pool.length) {
    return { generated_at: top10.generated_at, items: top10.speed_pool };
  }
  return { generated_at: top10?.generated_at,
           items: Array.isArray(top10?.items) ? top10.items : [] };
}

// Full catalog lives in latest_by_country.json (committed daily by
// the workflow); it can be ~10MB+, so cache per isolate for 5 min.
let catalogCache = { at: 0, payload: null };
export async function fetchCatalog(env, fetchImpl = fetch) {
  if (catalogCache.payload && Date.now() - catalogCache.at < 300000
      && fetchImpl === fetch) {
    return catalogCache.payload;
  }
  try {
    const payload = await fetchGithubJson(
      env, env.BY_COUNTRY_PATH || "latest_by_country.json", fetchImpl);
    // Accept only a catalog that actually carries configs: a
    // counts-only payload (no links/items) would make every
    // country/type/sub empty instead of using the fallback below.
    const hasConfigs = payload?.countries
      && Object.values(payload.countries).some((entry) =>
        (typeof entry?.links === "string" && entry.links.trim())
        || (Array.isArray(entry?.items)
            && entry.items.some((item) => item?.config)));
    if (hasConfigs) {
      if (fetchImpl === fetch) {
        catalogCache = { at: Date.now(), payload };
      }
      return payload;
    }
  } catch { /* fall through to embedded alive catalog */ }
  const top10 = await fetchLatestTop10(env, fetchImpl);
  // latest_by_country.json may be missing (workflow cannot commit
  // it) and embedded countries then carry counts without links,
  // which made every /sub/* empty. Synthesize a real catalog from
  // alive/speed/top10 pools so subs and test always have configs.
  const poolItems = [];
  for (const [code, entry] of Object.entries(top10.countries || {})) {
    poolItems.push(...catalogEntryItems(entry, code));
  }
  for (const list of [top10.alive_pool, top10.qualified_pool,
                      top10.speed_pool, top10.items]) {
    if (Array.isArray(list)) poolItems.push(...list);
  }
  const countries = {};
  // Dedup by sanitized config identity, not the raw string:
  // the same config rides the embedded country slice and the
  // alive/speed/top10 pools under different display names
  // (#fragment, vmess ps), so exact-string dedup counted it
  // 2-4 times and country/type totals exceeded every sub.
  const seenCfg = new Map();
  for (const item of poolItems) {
    const cfg = String(item?.config || "").trim();
    if (!cfg) continue;
    const key = sanitizeConfigForSub(cfg) || cfg.split("#")[0];
    const existing = seenCfg.get(key);
    if (existing) {
      // Keep the embedded row (authoritative type/country) but
      // upgrade its evidence from a pool copy of the same
      // config: alive flag and quality band must not be lost
      // just because the catalog copy was TCP-only/untested.
      if (item.alive === true && !existing.alive) {
        existing.alive = true;
        existing.tcp_only = false;
      }
      if (existing.quality_band == null
          && item.quality_band != null) {
        existing.quality_band = item.quality_band;
      }
      continue;
    }
    const code = /^[A-Z]{2}$/.test(String(item.country_code || ""))
      ? item.country_code : "??";
    const entry = countries[code] || (countries[code] = {
      code, name_fa: item.country_name_fa || code,
      flag: item.country_flag || "", count: 0, alive_count: 0, items: [] });
    const stored = { ...item, alive: item.alive !== false,
      type: item.type || configType(item), country_code: code };
    entry.items.push(stored);
    seenCfg.set(key, stored);
  }
  for (const entry of Object.values(countries)) {
    entry.count = entry.items.length;
    entry.alive_count = entry.items.filter((i) => i.alive).length;
  }
  const typeCounts = {};
  for (const entry of Object.values(countries)) {
    for (const item of entry.items) {
      typeCounts[item.type] = (typeCounts[item.type] || 0) + 1;
    }
  }
  const fallback = { generated_at: top10.generated_at,
           counts: Object.fromEntries(Object.entries(countries)
             .map(([c, e]) => [c, e.count])),
           type_counts: typeCounts,
           total: seenCfg.size,
           countries };
  // Cache the fallback too (same 5-min window): otherwise every
  // press/sub re-hits GitHub for the missing by-country file.
  if (fetchImpl === fetch && seenCfg.size) {
    catalogCache = { at: Date.now(), payload: fallback };
  }
  return fallback;
}
async function fetchByCountry(env, fetchImpl = fetch) {
  return fetchCatalog(env, fetchImpl);
}

async function sendConfigMessages(env, chatId, messages, items, fetchImpl, userId = null) {
  // Feedback button on a chunk refers to that chunk's first item;
  // chunks are not always CONFIG_CHUNK_SIZE long (long configs).
  const groups = chunkGroups(items.map((item, i) => formatConfigEntry(item, i)));
  return sendMessageList(env, chatId, messages, fetchImpl, async (i) => {
    const item = i === 0 ? null : items[groups[i - 1]?.[0]];
    return item
      ? feedbackKeyboard("config", item.pattern || "unknown")
      : replyKeyboardForUser(env, userId, chatId);
  }, userId);
}

export function formatAllSubMessages(payload, env) {
  const all = payload?.subs?.all ?? payload?.catalog_total;
  const alive = payload?.subs?.alive;
  let parts = Array.isArray(payload?.subs?.all_parts)
    ? payload.subs.all_parts.filter((n) => Number(n) > 0) : [];
  if (parts.length <= 1 && Number(all) > 2000) {
    // Payload predates all_parts; parts are 2000-config chunks.
    parts = [];
    for (let left = Number(all); left > 0; left -= 2000)
      parts.push(Math.min(2000, left));
  }
  const fa = (x) => Number(x).toLocaleString("fa-IR");
  const head = "🔗 <b>ساب همه کانفیگ‌ها</b>"
    + (all != null ? `\nهمه: ${fa(all)} کانفیگ` : "")
    + (parts.length > 1 ? ` در ${fa(parts.length)} بخش` : "")
    + (alive != null ? ` — زنده تست‌شده: ${fa(alive)}` : "")
    + `\n\n✅ فقط زنده‌ها (پیشنهادی):\n<code>${escapeHtml(subUrl(env, "alive"))}</code>`;
  const foot = "\n\nلینک رو توی برنامه‌ت به‌عنوان Subscription اضافه کن؛ خودش با اسکن روزانه به‌روز می‌شه.";
  if (parts.length <= 1)
    return [head + `\n\n<code>${escapeHtml(subUrl(env, "all"))}</code>` + foot];
  // 38 part links make one >4096-char message, which Telegram
  // rejects outright (bot appeared unchanged). Chunk the links
  // across messages, each safely under the limit.
  const lines = parts.map((n, i) =>
    `بخش ${fa(i + 1)} (${fa(n)} کانفیگ):`
    + `\n<code>${escapeHtml(subUrl(env, `all-${i + 1}`))}</code>`);
  const messages = [];
  let cur = head + "\n\n📦 همه کانفیگ‌ها در چند بخش (هر بخش رو جدا اضافه کن؛"
    + " ساب یک‌تکه برای گوشی سنگینه):";
  for (const line of lines) {
    if (cur.length + 1 + line.length > 3500) {
      messages.push(cur);
      cur = "📦 ادامه بخش‌ها:";
    }
    cur += "\n" + line;
  }
  messages.push(cur + foot);
  return messages;
}
export function formatAllSubMessage(payload, env) {
  return formatAllSubMessages(payload, env).join("\n");
}
export function applySubIndex(payload, index) {
  // subs/index.json is updated with the sub files themselves
  // (incl. manual alive imports between scans), so its counts
  // win over the scan payload's snapshot.
  if (!payload || !index || typeof index !== "object") return payload;
  const subs = { ...(payload.subs || {}) };
  if (Number.isFinite(Number(index.all))) subs.all = Number(index.all);
  if (Number.isFinite(Number(index.alive))) subs.alive = Number(index.alive);
  if (Array.isArray(index.all_parts)) subs.all_parts = index.all_parts;
  return { ...payload, subs };
}
// subs/index.json is independent of the scan payload, so fetch
// it in parallel with latest_top10.json instead of after it:
// the button waits for the slower of the two, not their sum.
function fetchSubIndex(env, fetchImpl) {
  return fetchGithubJson(env, "subs/index.json", fetchImpl)
    .catch(() => null);
}
async function sendAllSub(env, chatId, fetchImpl, userId = null) {
  void sendTyping(env, chatId, fetchImpl);
  const [rawPayload, index] = await Promise.all([
    fetchLatestTop10(env, fetchImpl).catch(() => null),
    fetchSubIndex(env, fetchImpl),
  ]);
  const payload = applySubIndex(rawPayload, index);
  const messages = formatAllSubMessages(payload, env);
  for (let i = 0; i < messages.length; i++) {
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: messages[i],
      parse_mode: "HTML", disable_web_page_preview: true,
      ...(i === messages.length - 1
        ? { reply_markup: await replyKeyboardForUser(env, userId, chatId) }
        : {}),
    }, fetchImpl);
  }
  return { ok: true, action: "all_sub", messages: messages.length };
}
async function sendLatestTop10(env, chatId, fetchImpl, userId = null) {
  try {
    const payload = await fetchLatestTop10(env, fetchImpl);
    const items = (Array.isArray(payload.items) ? payload.items : [])
      .filter((item) => item?.config).slice(0, 10);
    const messages = formatTop10Messages({ ...payload, items });
    if (items.length && messages.length) {
      messages[0] += `\n🔗 لینک ساب همه کانفیگ‌ها:\n<code>${escapeHtml(subUrl(env, "all"))}</code>`;
    }
    const { failed } = await sendConfigMessages(
      env, chatId, messages, items, fetchImpl, userId);
    return { ok: true, action: "top10", count: items.length, failed };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم آخرین لیست رو از گیت‌هاب بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "top10_error" };
  }
}

export async function fetchAliveCatalog(env, fetchImpl = fetch) {
  const top10 = await fetchLatestTop10(env, fetchImpl);
  const items = [];
  const push = (list) => { if (Array.isArray(list)) items.push(...list); };
  push(top10.alive_pool); push(top10.qualified_pool); push(top10.items);
  push(top10.speed_pool);
  for (const entry of Object.values(top10.countries || {})) push(entry?.items);
  if (!items.length) {
    const pool = await fetchSpeedPool(env, fetchImpl);
    return { generated_at: pool.generated_at, items: pool.items || [] };
  }
  return { generated_at: top10.generated_at, items,
           countries: top10.countries, country_counts: top10.country_counts };
}

async function sendTop50(env, chatId, fetchImpl, userId = null) {
  try {
    const payload = await fetchAliveCatalog(env, fetchImpl);
    const items = sortTop50Items(payload.items).slice(0, 50);
    const messages = formatTop50Messages(payload);
    if (items.length && messages.length) {
      messages[0] += `\n🔗 لینک ساب همه کانفیگ‌های زنده:\n<code>${escapeHtml(subUrl(env, "alive"))}</code>`;
    }
    const { failed } = await sendMessageList(
      env, chatId, messages, fetchImpl,
      async (i) => (i === 0
        ? replyKeyboardForUser(env, userId, chatId) : null), userId);
    return { ok: true, action: "top50", count: items.length, failed,
             qualified: items.filter(isIranQualified).length };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم آخرین لیست رو از گیت‌هاب بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "top50_error" };
  }
}

async function sendMyTop50(env, chatId, userId, fetchImpl) {
  void sendTyping(env, chatId, fetchImpl);
  const userHash = await hashUserId(
    userId, env.TELEGRAM_WEBHOOK_SECRET || "");
  const stored = await getUserResults(env, userHash);
  if (!stored?.top?.length) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "هنوز نتیجه تستی برای اینترنت تو ندارم. اول VPN رو خاموش کن و دکمه «تست از اینترنت من» رو بزن تا کانفیگ‌ها از اینترنت خودت تست بشن؛ بعد این دکمه ۵۰ تای برتر اینترنت تو رو می‌فرسته.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "mytop50_empty", count: 0 };
  }
  try {
    // The personal sub URL depends only on userHash, not on the
    // catalog: issue it in parallel with the GitHub fetch
    // instead of after formatting. Read-only (state "get"), and
    // the catch keeps the empty-list early return below from
    // leaving an unhandled rejection behind.
    const personalUrlPromise = issuePersonalSubUrl(env, userHash)
      .catch(() => "");
    const payload = await fetchAliveCatalog(env, fetchImpl).catch(() => ({ items: [] }));
    const byId = new Map();
    for (const i of payload.items || []) {
      const key = configJoinKey(i);
      if (key && !byId.has(key)) byId.set(key, i);
      if (!byId.has(itemId(i))) byId.set(itemId(i), i);
      if (i?.id && !byId.has(String(i.id))) byId.set(String(i.id), i);
    }
    const cutoff = Date.now() - 14 * 24 * 3600 * 1000;
    const entries = [...stored.top].filter((t) => !t.ts || t.ts >= cutoff)
      .map((t) => ({ item: byId.get(configJoinKey(t.config || ""))
        || byId.get(t.id) || (t.config ? {
        id: t.id, config: t.config, alive: Boolean(t.scanner_alive),
        youtube_ok: Boolean(t.youtube_ok),
        speed_mbps: t.speed_mbps, quality_band: t.quality_band,
        display_name: t.name || "کانفیگ تست تو",
        country_code: t.country || "", type: t.type || "",
        pattern: t.pattern || "unknown" } : null), ms: t.ms,
        score: storedScore(t), pattern: t.pattern,
        scanner_alive: t.scanner_alive, youtube_ok: t.youtube_ok,
        speed_mbps: t.speed_mbps, quality_band: t.quality_band,
        refined: t.refined, successes: t.successes, loss: t.loss,
        evidence: t.evidence || (t.score ? "" : "legacy") }))
      .filter((e) => e.item)
      .sort(comparePersonal)
      .slice(0, 50);
    if (!entries.length) {
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: "کانفیگ‌های تست قبلی‌ت دیگه توی اسکن جدید نیستن. VPN رو خاموش کن و دوباره «تست از اینترنت من» رو بزن.",
        reply_markup: await replyKeyboardForUser(env, userId, chatId),
      }, fetchImpl);
      return { ok: true, action: "mytop50_stale", count: 0 };
    }
    const messages = formatMyTop50Messages(entries, payload.generated_at);
    const personalUrl = await personalUrlPromise;
    if (personalUrl) {
      messages[0] += `\n🔗 لینک ساب فقط کانفیگ‌های قبول‌شده تست تو:\n<code>${escapeHtml(personalUrl)}</code>\n♻️ اگه لینکت لو رفت /revokesub رو بزن تا باطل بشه.`;
    }
    const groups = myTop50Layout(entries).groups;
    const { failed } = await sendMessageList(
      env, chatId, messages, fetchImpl, async (i) => {
        if (i === 0) return replyKeyboardForUser(env, userId, chatId);
        const group = groups[i - 1] || [];
        return myTop50ChunkKeyboard(
          group.map((j) => entries[j]), group[0] || 0);
      }, userId);
    return { ok: true, action: "mytop50", count: entries.length, failed };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم آخرین لیست رو از گیت‌هاب بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "mytop50_error" };
  }
}

async function sendSingle(env, chatId, id, fetchImpl, userId = null) {
  try {
    let item = null;
    // Personal passed configs only ever go to a private chat
    // (group chat ids are negative) and only while fresh, matching
    // the 14-day window of /mine and the personal sub.
    if (userId != null && Number(chatId) > 0) {
      const stored = await getUserResults(env, await hashUserId(
        userId, env.TELEGRAM_WEBHOOK_SECRET || ""));
      const cutoff = Date.now() - 14 * 24 * 3600 * 1000;
      const t = (stored?.top || []).find((x) => x.id === id && x.config
        && (!x.ts || x.ts >= cutoff));
      if (t) item = { id: t.id, config: t.config, alive: true,
        display_name: t.name || "کانفیگ قبول‌شده تست تو",
        country_code: t.country || "", type: t.type || "",
        pattern: t.pattern || "unknown" };
    }
    if (!item) {
      const payload = await fetchAliveCatalog(env, fetchImpl);
      item = (payload.items || []).find(
        (i) => itemId(i) === id || String(i?.id || "") === id);
    }
    if (!item) {
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: "این کانفیگ دیگه توی اسکن جدید نیست. دوباره «۵۰ تای برتر اینترنت من» رو بزن (اگه لازم شد تست رو تکرار کن).",
        reply_markup: await replyKeyboardForUser(env, userId, chatId),
      }, fetchImpl);
      return { ok: true, action: "single_missing", count: 0 };
    }
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: formatConfigEntry(item, 0),
      parse_mode: "HTML", disable_web_page_preview: true,
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "single", count: 1 };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم این کانفیگ رو بگیرم. چند دقیقه دیگه دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "single_error" };
  }
}

async function sendCountries(env, chatId, fetchImpl, userId = null, offset = 0) {
  void sendTyping(env, chatId, fetchImpl);
  try {
    const payload = await fetchByCountry(env, fetchImpl);
    const available = Object.entries(payload.countries || {})
      .map(([code, e]) => countryAvailable(e, code).count)
      .filter((n) => n > 0);
    const countryCount = available.length;
    const total = available.reduce((a, b) => a + b, 0);
    const keyboard = countryKeyboard(payload, offset);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: keyboard.inline_keyboard.length
        ? `کشور موردنظرت رو انتخاب کن (عدد اول = کانفیگ‌های قابل دریافت اون کشور، ✅ = زنده تست‌شده؛ مجموع ${total} کانفیگ در ${countryCount} کشور):`
        : "لیست کشورها هنوز ساخته نشده؛ بعد از اسکن بعدی دوباره دکمه کشورها رو بزن.",
      // Telegram rejects an empty inline_keyboard.
      reply_markup: keyboard.inline_keyboard.length
        ? keyboard : await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "countries", offset, country_count: countryCount };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "لیست کشورها هنوز ساخته نشده؛ بعد از اسکن ساعتی بعدی دوباره دکمه کشورها رو بزن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "countries_error" };
  }
}

async function sendCountry(env, chatId, code, fetchImpl, offset = 0, userId = null) {
  void sendTyping(env, chatId, fetchImpl);
  try {
    const payload = await fetchByCountry(env, fetchImpl);
    const all = catalogEntryItems(payload.countries?.[code], code);
    offset = all.length
      ? Math.min(Math.max(0, Math.floor(offset) || 0),
                 Math.floor((all.length - 1) / 50) * 50)
      : 0;
    const items = all.slice(offset, offset + 50);
    const messages = formatCountryMessages(payload, code, offset);
    if (offset === 0 && items.length && messages.length) {
      // Only advertise sub links that would import non-empty:
      // a country whose configs all fail sanitizing has an
      // empty GitHub sub file, and linking it reads as a bug.
      // Advertised counts are the sub's actual line counts
      // (sanitized + deduped + per-server cap), not the raw
      // catalog count for the country.
      const subCounts = subscriptionCountsByType(all, (it) =>
        it.type && CATALOG_TYPE_KEYS.includes(it.type)
          ? it.type : configType(it));
      if (subCounts.total) {
        messages[0] += `\n🔗 لینک ساب این کشور (${subCounts.total} کانفیگ قابل وارد کردن):\n<code>${escapeHtml(subUrl(env, code))}</code>`;
      }
      const typeCounts = subCounts.byType;
      const combined = CONFIG_TYPES.filter(([k]) => typeCounts[k])
        .map(([k, label]) => `${label} (${typeCounts[k]}):\n<code>${escapeHtml(subUrl(env, `${code}/${k}`))}</code>`);
      if (combined.length)
        messages[0] += `\n\n🧩 ساب‌های جدا بر اساس نوع:\n` + combined.join("\n");
    }
    const { failed } = await sendMessageList(
      env, chatId, messages, fetchImpl, async (i) => {
        const more = i === messages.length - 1
          ? countryMoreKeyboard(code, offset, all.length) : null;
        return more || replyKeyboardForUser(env, userId, chatId);
      }, userId);
    return { ok: true, action: "country", code, count: items.length,
             total: all.length, offset, failed };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم لیست این کشور رو بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "country_error", code };
  }
}

async function sendTypes(env, chatId, fetchImpl, userId = null) {
  void sendTyping(env, chatId, fetchImpl);
  try {
    const payload = await fetchCatalog(env, fetchImpl);
    const items = catalogAllItems(payload);
    // Deduped group counts, matching the type list totals below
    // (payload type_counts can count duplicate configs twice).
    const keyboard = typeKeyboard(items);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: keyboard.inline_keyboard.length
        ? `نوع کانفیگ رو انتخاب کن (عدد داخل پرانتز = کانفیگ‌های لیست اون نوع، ✅ زنده تست‌شده اول؛ مجموع ${items.length}؛ ساب هر نوع نسخهٔ بدون‌تکراری و قابل‌واردکردنه و تعدادش کمتره):`
        : "کاتالوگ روزانه هنوز آماده نیست؛ بعداً دوباره امتحان کن.",
      reply_markup: keyboard.inline_keyboard.length
        ? keyboard : await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "types" };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: "کاتالوگ روزانه هنوز آماده نیست؛ بعداً دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "types_error" };
  }
}

async function sendType(env, chatId, type, fetchImpl, offset = 0, userId = null) {
  void sendTyping(env, chatId, fetchImpl);
  try {
    const payload = await fetchCatalog(env, fetchImpl);
    const items = catalogAllItems(payload, { type });
    // Pagination totals must match formatTypeMessages, which
    // dedupes by id; using the raw count offered a phantom
    // next page that re-sent the last page.
    const all = groupByType(items)[type] || [];
    offset = all.length
      ? Math.min(Math.max(0, Math.floor(offset) || 0),
                 Math.floor((all.length - 1) / 50) * 50)
      : 0;
    const messages = formatTypeMessages(items, type, offset, payload.generated_at);
    if (offset === 0 && all.length && messages.length
        && all.some((it) => sanitizeConfigForSub(it.config))) {
      messages[0] += `\n🔗 لینک ساب این نوع (کپی کن توی برنامه‌ت):\n<code>${escapeHtml(subUrl(env, `type/${type}`))}</code>`;
    }
    const { failed } = await sendMessageList(
      env, chatId, messages, fetchImpl, async (i) => {
        const more = i === messages.length - 1
          ? typeMoreKeyboard(type, offset, all.length) : null;
        return more || replyKeyboardForUser(env, userId, chatId);
      }, userId);
    return { ok: true, action: "type", type, count: Math.min(50, Math.max(0, all.length - offset)), total: all.length, offset, failed };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: "فعلاً نتونستم کاتالوگ رو بخونم. بعداً دوباره امتحان کن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: false, action: "type_error", type };
  }
}

async function sendStatus(env, chatId, fetchImpl, userId = null) {
  void sendTyping(env, chatId, fetchImpl);
  const [rawTop10, storeStatus, index] = await Promise.all([
    fetchLatestTop10(env, fetchImpl).catch(() => null),
    getStoreStatus(env),
    fetchSubIndex(env, fetchImpl),
  ]);
  const top10 = applySubIndex(rawTop10, index);
  await telegram(env, "sendMessage", {
    chat_id: chatId,
    text: formatStatusMessage(top10, storeStatus),
    parse_mode: "HTML",
    disable_web_page_preview: true,
    reply_markup: await replyKeyboardForUser(env, userId, chatId),
  }, fetchImpl);
  return { ok: true, action: "status" };
}

// Commands may be addressed to a specific bot in groups
// (/test@OtherBot): only ours (env BOT_USERNAME, default
// @muv2tester_bot) may trigger actions. Case-insensitive.
function isBotCommand(text, env, ...names) {
  const m = /^\/([A-Za-z0-9_]+)(?:@([A-Za-z0-9_]+))?(?:\s|$)/.exec(String(text || ""));
  if (!m || !names.includes(m[1].toLowerCase())) return false;
  if (!m[2]) return true;
  const bot = String(env?.BOT_USERNAME || "muv2tester_bot")
    .replace(/^@/, "").toLowerCase();
  return m[2].toLowerCase() === bot;
}
// Group/supergroup/channel ids are negative; do not rely on
// chat.type alone (it may be absent) for personal features.
function isPrivateChat(chat) {
  return chat?.id != null && Number(chat.id) > 0
    && (!chat.type || chat.type === "private");
}

const seenUpdateIds = new Set();
export async function handleUpdate(update, env, fetchImpl = fetch, ctx = null) {
  // Telegram retries webhook deliveries that time out (long proxy /
  // 50-config sends); without dedupe the user gets everything twice.
  if (update?.update_id != null) {
    if (seenUpdateIds.has(update.update_id)) {
      return { ok: true, ignored: true, duplicate: true };
    }
    seenUpdateIds.add(update.update_id);
    if (seenUpdateIds.size > 1000) {
      seenUpdateIds.delete(seenUpdateIds.values().next().value);
    }
  }
  const message = update?.message;
  const callback = update?.callback_query;
  if (message?.text && message.chat?.id == null) {
    return { ok: true, ignored: true };
  }
  if (callback && callback.message?.chat?.id == null) {
    if (callback.id) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این دکمه دیگه فعال نیست؛ از دکمه‌های پایین صفحه استفاده کن.",
      }, fetchImpl);
    }
    return { ok: true, ignored: true };
  }

  // Admin user registry: record name/username/time on /start and
  // button/command use. Visible only via admin-only /users.
  {
    const from = message?.from || callback?.from;
    const chatId0 = message?.chat?.id ?? callback?.message?.chat?.id;
    if (from?.id && chatId0 != null
        && isAllowed(env, chatId0, from.id)) {
      const action = callback ? "button"
        : isBotCommand(message?.text, env, "start") ? "start"
        : String(message?.text || "").startsWith("/") ? "command"
        : "button";
      // Registry bookkeeping must not delay the action the user
      // pressed: in production ctx.waitUntil lets the DO write
      // finish after the response. Without ctx (tests, direct
      // calls) keep awaiting so recording stays deterministic.
      // recordBotUser never throws.
      if (ctx?.waitUntil) ctx.waitUntil(recordBotUser(env, from, action));
      else await recordBotUser(env, from, action);
    }
  }

  if (isBotCommand(message?.text, env, "users")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    const storedAdmin = await getStoredAdminId(env);
    if (!isPrivateChat(message.chat)
        || !isAdmin(env, chatId, userId, storedAdmin)) {
      // Never expose the list (or confirm details) to others.
      if (isPrivateChat(message.chat)) {
        await telegram(env, "sendMessage", {
          chat_id: chatId,
          text: "این دستور فقط برای صاحب رباته.",
        }, fetchImpl);
      }
      return { ok: true, action: "users_denied" };
    }
    for (const text of formatUsersMessages(await getBotUsers(env))) {
      await telegram(env, "sendMessage", {
        chat_id: chatId, text, parse_mode: "HTML",
        disable_web_page_preview: true,
        reply_markup: await replyKeyboardForUser(env, userId, chatId),
      }, fetchImpl);
    }
    return { ok: true, action: "users" };
  }

  if (isBotCommand(message?.text, env, "broadcast")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    const storedAdmin = await getStoredAdminId(env);
    if (!isPrivateChat(message.chat)
        || !isAdmin(env, chatId, userId, storedAdmin)) {
      if (isPrivateChat(message.chat)) {
        await telegram(env, "sendMessage", {
          chat_id: chatId,
          text: "این دستور فقط برای صاحب رباته.",
        }, fetchImpl);
      }
      return { ok: true, action: "broadcast_denied" };
    }
    const text = String(message.text || "")
      .replace(/^\/broadcast(?:@[A-Za-z0-9_]+)?\s*/i, "").trim();
    if (!text) {
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: "📣 متن پیام رو بعد از دستور بنویس:\n/broadcast متن پیام",
      }, fetchImpl);
      return { ok: true, action: "broadcast_usage" };
    }
    const run = async () => {
      const r = await broadcastToUsers(env, escapeHtml(text),
        { fetchImpl });
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: `📣 پیام همگانی تموم شد: ${r.sent} نفر گرفتن`
          + (r.failed ? `، ${r.failed} نفر نشد (بلاک/حذف)` : "")
          + ` از ${r.total} کاربر ثبت‌شده.`,
      }, fetchImpl).catch(() => {});
      return r;
    };
    if (ctx?.waitUntil) {
      ctx.waitUntil(run().catch(() => {}));
      await telegram(env, "sendMessage", {
        chat_id: chatId, text: "📣 دارم پیام رو برای همه می‌فرستم…",
      }, fetchImpl);
    } else {
      await run();
    }
    return { ok: true, action: "broadcast" };
  }

  if (isBotCommand(message?.text, env, "start")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await setupBotMenu(env, fetchImpl, chatId);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "سلام! 👋\n\n📶 <b>تست از اینترنت من</b>: VPN رو خاموش کن و تست بگیر؛ قبول‌شده‌ها ذخیره می‌شن.\n🏆 <b>۵۰ تای برتر اینترنت من</b>: بهترین‌های تست خودت + ساب شخصی.\n🔗 <b>ساب همه کانفیگ‌ها</b>: لینک ساب کامل + فقط زنده‌ها.\n🌍 <b>کشورها</b> و 🧩 <b>نوع کانفیگ</b>: همه کانفیگ‌ها با لینک ساب جدا.\n🔌 <b>پروکسی</b>: پروکسی تلگرام تست‌شده از ایران.\n\nاز دکمه‌های پایین صفحه انتخاب کن؛ 📊 وضعیت اسکنر و ❓ راهنما توی منوی کنار کادر پیامه. برای بستن دکمه‌ها «⬇️ بستن دکمه‌ها» یا /hide رو بزن؛ با /start برمی‌گردن.",
      parse_mode: "HTML",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "start" };
  }

  // Minimize: hide button / /hide removes the reply keyboard;
  // /start (above) is what brings it back.
  if (message?.text?.trim() === HIDE_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "hide")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "⬇️ دکمه‌ها بسته شدن. برای برگردوندنشون /start رو بزن.",
      reply_markup: removeKeyboard(),
    }, fetchImpl);
    return { ok: true, action: "hide" };
  }

  // Bottom reply-keyboard button: Telegram sends its label as text.
  if (message?.text?.trim() === BUTTON_TEXT ||
      message?.text?.trim() === LEGACY_BUTTON_TEXT ||
      message?.text?.trim() === TOP50_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "configs", "top50")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendAllSub(env, chatId, fetchImpl, userId);
  }

  if (isBotCommand(message?.text, env, "revokesub")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    if (!isPrivateChat(message.chat) || userId == null) {
      await telegram(env, "sendMessage", { chat_id: chatId,
        text: "ابطال ساب شخصی رو توی چت خصوصی ربات بزن." }, fetchImpl);
      return { ok: true, action: "revokesub_private_only" };
    }
    const userHash = await hashUserId(
      userId, env.TELEGRAM_WEBHOOK_SECRET || "");
    await personalSubState(env, userHash, "revoke");
    const url = await issuePersonalSubUrl(env, userHash);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "♻️ لینک ساب شخصی قبلی‌ت باطل شد."
        + (url ? `\nلینک جدید:\n<code>${escapeHtml(url)}</code>` : ""),
      parse_mode: "HTML", disable_web_page_preview: true,
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "revokesub" };
  }

  if (message?.text?.trim() === MYTOP50_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "mytop50", "mine")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    if (!isPrivateChat(message.chat) || userId == null) {
      // Personal list + signed sub link must not leak to a group.
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: "«۵۰ تای برتر اینترنت من» رو توی چت خصوصی ربات بزن تا لینک ساب شخصی‌ت اینجا دیده نشه.",
      }, fetchImpl);
      return { ok: true, action: "mytop50_private_only" };
    }
    return sendMyTop50(env, chatId, userId, fetchImpl);
  }

  const singleId = parseSingleCallback(callback?.data);
  if (singleId) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id, text: "دارم همون کانفیگ رو جدا می‌فرستم…",
    }, fetchImpl);
    return sendSingle(env, chatId, singleId, fetchImpl, userId);
  }

  if (message?.text?.trim() === TEST_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "test")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    if (!isPrivateChat(message.chat) || userId == null) {
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text: "تست از اینترنت من رو توی چت خصوصی ربات بزن.",
      }, fetchImpl);
      return { ok: true, action: "test_private_only" };
    }
    const testUrl = await testPageUrlForUser(env, userId);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "VPN رو خاموش کن و دکمه زیر رو بزن تا تست از اینترنت خودت شروع بشه:",
      reply_markup: { inline_keyboard: [[
        { text: "📶 شروع تست از اینترنت من",
          web_app: { url: testUrl } }]] },
    }, fetchImpl);
    return { ok: true, action: "test_link" };
  }

  if (message?.text?.trim() === COUNTRIES_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "countries")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendCountries(env, chatId, fetchImpl, userId);
  }

  if (message?.text?.trim() === TYPES_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "types")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendTypes(env, chatId, fetchImpl, userId);
  }

  const typeMatch = /^type:([a-z0-9]+):(\d+)$/.exec(callback?.data || "");
  if (typeMatch && CONFIG_TYPES.some(([k]) => k === typeMatch[1])) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id, text: "دارم کانفیگ‌های این نوع رو می‌فرستم…",
    }, fetchImpl);
    return sendType(env, chatId, typeMatch[1], fetchImpl, Number(typeMatch[2]), userId);
  }

  if (isBotCommand(message?.text, env, "status")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendStatus(env, chatId, fetchImpl, userId);
  }

  if (message?.text?.trim() === PROXY_BUTTON_TEXT ||
      isBotCommand(message?.text, env, "proxy")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendProxies(env, chatId, fetchImpl, ctx, userId);
  }

  const proxyPageMatch = /^proxy:page:(\d+)$/.exec(callback?.data || "");
  if (proxyPageMatch) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery",
      { callback_query_id: callback.id }, fetchImpl);
    const stored = await getStoredProxies(env);
    if (!stored?.items?.length) {
      return sendProxies(env, chatId, fetchImpl, ctx, userId);
    }
    return sendProxyPayload(env, chatId, stored, fetchImpl, userId,
      Number(proxyPageMatch[1]), callback.message?.message_id);
  }

  const feedback = parseFeedbackCallback(callback?.data);
  if (feedback) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await recordFeedback(env, { ...feedback,
      // message_id is only unique per chat: include chatId or a
      // vote in one chat blocks the same user's vote in another.
      dedupe_key: await hashUserId(`${chatId}:${userId}:${callback.message?.message_id || ""}:${feedback.listType}:${feedback.pattern}`, env.TELEGRAM_WEBHOOK_SECRET || "") });
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id,
      text: feedback.verdict === "ok"
        ? "ممنون! ثبت شد ✅" : "ممنون! ثبت شد، کمک می‌کنه بهترش کنیم.",
    }, fetchImpl);
    return { ok: true, action: "feedback", ...feedback };
  }

  const countryListMatch = /^countrylist:(\d+)$/.exec(callback?.data || "");
  if (countryListMatch) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id, text: "کشورهای بعدی…",
    }, fetchImpl);
    return sendCountries(env, chatId, fetchImpl, userId,
                         Number(countryListMatch[1]));
  }

  const countryMatch = /^country:([A-Z?]{2})(?::(\d+))?$/.exec(callback?.data || "");
  if (countryMatch) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.", show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id,
      text: "دارم کانفیگ‌های این کشور رو می‌فرستم…",
    }, fetchImpl);
    return sendCountry(env, chatId, countryMatch[1], fetchImpl,
                       Number(countryMatch[2] || 0), userId);
  }

  // Old inline buttons on earlier hourly messages.
  if (callback?.data === CALLBACK_DATA) {
    const chatId = callback.message?.chat?.id;
    const userId = callback.from?.id;
    if (!isAllowed(env, chatId, userId)) {
      await telegram(env, "answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "این ربات برای این چت فعال نیست.",
        show_alert: true,
      }, fetchImpl);
      return { ok: true, ignored: true };
    }
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id,
      text: "دارم لینک ساب رو می‌فرستم…",
    }, fetchImpl);
    return sendAllSub(env, chatId, fetchImpl, userId);
  }

  if (isBotCommand(message?.text, env, "help")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "❓ راهنما\n\n📶 تست از اینترنت من — VPN رو خاموش کن، بعد تست بگیر\n🏆 ۵۰ تای برتر اینترنت من — تأییدشده‌ها اول (تونل+یوتیوب اسکنر + TLS تکراری اینترنت تو)، تأییدنشده‌ها جدا؛ ساب شخصی فقط تأییدشده‌ها\n🔗 ساب همه کانفیگ‌ها — لینک ساب کامل و زنده‌ها\n♻️ /revokesub — باطل کردن لینک ساب شخصی لو رفته\n🌍 کشورها — کانفیگ و ساب هر کشور\n🧩 نوع کانفیگ — ساب Reality/TCP/WS و…\n🔌 پروکسی — پروکسی تلگرام تست‌شده از ایران\n📊 وضعیت اسکنر — آخرین اسکن و تعداد کانفیگ‌ها\n⬇️ /hide — بستن دکمه‌های پایین صفحه (برگردوندن با /start)\n\n▶️ <b>تلگرام میاد ولی یوتیوب نه؟</b> توی v2rayNG: تنظیمات ← Routing رو روی «Bypass LAN and mainland» نذار؛ حالت Global یا Bypass LAN. Sniffing روشن، Enable IPv6 خاموش، FakeDNS خاموش، VPN MTU روی 1400، Block udp443 روشن، DNS رو 8.8.8.8 بذار. کانفیگ‌های دارای برچسب «▶️ یوتیوب ✅» توی لیست‌ها تست یوتیوب رو رد کردن؛ اونا رو اول امتحان کن.\n\n💡 لینک ساب رو کپی کن توی برنامه‌ت؛ زیر هر لیست هم با ✅/❌ بگو کار کرد یا نه تا لیست‌ها بهتر بشن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "help" };
  }

  if (message?.text && isPrivateChat(message.chat)) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "🤔 این پیام رو نفهمیدم. از دکمه‌های پایین صفحه یا منوی کنار کادر پیام استفاده کن؛ برای راهنما /help رو بزن.",
      reply_markup: await replyKeyboardForUser(env, userId, chatId),
    }, fetchImpl);
    return { ok: true, action: "unknown_text_help" };
  }

  if (callback?.id) {
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id,
      text: "این دکمه دیگه فعال نیست؛ از دکمه‌های پایین صفحه استفاده کن.",
    }, fetchImpl);
  }
  return { ok: true, ignored: true };
}


// Browser test targets from the whole speed pool (up to 500).
// Only id/host/port/pattern/name/speed leave the Worker — never
// config links or credentials.
export function validTestHost(host) {
  const h = String(host || "").trim().toLowerCase()
    .replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h || h.length > 253 || h.includes("_")) return "";
  if (h === "localhost" || /\.(local|internal|localhost)$/.test(h)) return "";
  const privateV4 = (a, b, c) =>
    a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && (b === 0 || b === 88 || b === 168))
    || (a === 198 && (b === 18 || b === 19))
    // Documentation ranges are never reachable; a fast DNS/connect
    // failure would otherwise count as a passed personal test.
    || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113);
  // IPv4 / IPv6 literal: only globally routable addresses may be
  // probed from the user's browser (no LAN/CGNAT/reserved targets).
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const parts = h.split(".");
    // Leading zeros are parsed as octal by browsers
    // (0177.0.0.1 == 127.0.0.1): reject the ambiguous form.
    if (parts.some((part) => part.length > 1 && part.startsWith("0"))) return "";
    const [a, b, c] = parts.map(Number);
    if (!parts.every((part) => Number(part) <= 255)) return "";
    return privateV4(a, b, c) ? "" : h;
  }
  if (h.includes(":")) {
    if (!/^[0-9a-f:]+$/.test(h) || h.includes(":::")) return "";
    const halves = h.split("::");
    if (halves.length > 2) return "";
    const parseGroups = (text) => (text === "" ? []
      : text.split(":").map((g) =>
          (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
    let groups;
    if (halves.length === 2) {
      const left = parseGroups(halves[0]);
      const right = parseGroups(halves[1]);
      if (left.length + right.length >= 8) return "";
      groups = [...left,
        ...Array(8 - left.length - right.length).fill(0), ...right];
    } else {
      groups = parseGroups(h);
      if (groups.length !== 8) return "";
    }
    if (groups.some((g) => !Number.isInteger(g))) return "";
    const [g0, g1] = groups;
    if (groups.every((g) => g === 0)) return "";  // unspecified
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
      return "";  // loopback
    }
    if ((g0 & 0xffc0) === 0xfe80) return "";  // link-local fe80::/10
    if ((g0 & 0xffc0) === 0xfec0) return "";  // site-local fec0::/10
    if ((g0 & 0xfe00) === 0xfc00) return "";  // unique-local fc00::/7
    if ((g0 & 0xff00) === 0xff00) return "";  // multicast
    if (g0 === 0x0100 && g1 === 0) return "";  // discard 100::/64-ish
    if (g0 === 0x2001 && (g1 === 0 || g1 === 2 || g1 === 0x0db8
        || (g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) {
      return "";  // Teredo/benchmarking/documentation/ORCHID
    }
    if (g0 === 0x0064 && g1 === 0xff9b && groups[2] === 1) return "";
    // IPv4-mapped / 6to4: the embedded IPv4 must itself be public.
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
      return privateV4(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8)
        ? "" : h;
    }
    if (g0 === 0x2002
        && privateV4(g1 >> 8, g1 & 0xff, groups[2] >> 8)) return "";
    return h;
  }
  // Domain: labels + alpha TLD. This rejects the old bug where a
  // vmess:// base64 payload was treated as the hostname (leaking
  // the whole config JSON to the browser and breaking the test).
  if (h.split(".").some((label) => !label || label.length > 63)) return "";
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h)) return "";
  if (!/\.[a-z]{2,}$/.test(h)) return "";
  return h;
}

export function parseConfigHostPort(item) {
  // Scanner payloads carry the real server host/port; trust those
  // first (URL parsing alone breaks vmess/ss links).
  let host = validTestHost(item?.host);
  let port = Number(item?.port);
  if (host && Number.isInteger(port) && port > 0 && port < 65536) {
    return { host, port };
  }
  const raw = String(item?.config || "");
  try {
    if (raw.startsWith("vmess://")) {
      const payload = raw.slice(8).split("#")[0];
      const json = JSON.parse(atob(payload.replace(/-/g, "+")
        .replace(/_/g, "/").padEnd(Math.ceil(payload.length / 4) * 4, "=")));
      host = validTestHost(json.add);
      port = Number(json.port);
    } else {
      const u = new URL(raw);
      host = validTestHost(decodeURIComponent(u.hostname));
      port = Number(u.port || 443);
      if (!host && raw.startsWith("ss://")) {
        // Legacy ss://base64(method:pass@host:port)
        const body = raw.slice(5).split("#")[0].split("?")[0];
        const decoded = atob(body.replace(/-/g, "+").replace(/_/g, "/")
          .padEnd(Math.ceil(body.length / 4) * 4, "="));
        const m = /@([^@:]+):(\d+)$/.exec(decoded);
        if (m) { host = validTestHost(m[1]); port = Number(m[2]); }
      }
    }
  } catch { return null; }
  return host && Number.isInteger(port) && port > 0 && port < 65536
    ? { host, port } : null;
}

export function extractTestTargets(payload, limit = 500) {
  const rawItems = Array.isArray(payload?.items) ? payload.items : [];
  const items = [...rawItems].sort((a, b) => {
    const ra = aliveRank(a), rb = aliveRank(b);
    for (let i = 0; i < ra.length; i += 1) if (ra[i] !== rb[i]) return ra[i] - rb[i];
    return 0;
  });
  const targets = [];
  const seen = new Set();
  const hostCount = new Map();
  for (const item of items) {
    if (targets.length >= limit) break;
    const hpParsed = parseConfigHostPort(item);
    if (!hpParsed || !isBrowserTestable(item, hpParsed.port)) continue;
    const { host, port } = hpParsed;
    const id = itemId(item);
    const hp = `${host}:${port}`;
    if (seen.has(id) || seen.has(hp)) continue;
    // Cap per host: many ports on one server are one network
    // path, and later probes to it get cached-DNS timing that
    // is not comparable with cold probes to other hosts.
    if ((hostCount.get(host) || 0) >= 4) continue;
    seen.add(id); seen.add(hp);
    hostCount.set(host, (hostCount.get(host) || 0) + 1);
    targets.push({ id, host, port,
      pattern: configPattern(item),
      name: String(item.display_name || item.name || "کانفیگ").slice(0, 40),
      country: String(item.country_code || item.country || "").slice(0, 8),
      type: String(item.type || item.pattern || "").slice(0, 24),
      alive: isIranQualified(item), youtube_ok: item.youtube_ok === true,
      https_ok: item.https_ok === true,
      quality_band: qualityBand(item),
      scanner_verified: scannerVerified(item),
      speed_mbps: effectiveSpeed(item) >= 0
        ? effectiveSpeed(item) : null });
  }
  return targets;
}

const TYPE_RANK = { plain: 0, trojan: 1, vmess: 2, ws: 3, grpc: 4,
  xhttp: 5, reality: 6, ss: 7, hysteria2: 8, other: 9 };
// Cache by payload identity: fetchCatalog returns the same
// object for 5 min. A generated_at+total key went stale when a
// fallback catalog and the real catalog shared both values, so
// refs then resolved against the wrong catalog.
const testTargetsCache = new WeakMap();

// Mirror of run_scan.config_pattern_class: coarse protocol/
// transport class from the config link itself. Catalog items carry
// only a type digit, and the old type->pattern guess mapped every
// trojan/vmess/hysteria2 target to "unknown" (browser aggregates
// were unknown n=200) and every plain target to plain_domain_sni
// even for bare-IP/no-SNI. Never returns host/credentials.
export function configPattern(item) {
  if (item?.pattern && item.pattern !== "unknown"
      && FEEDBACK_PATTERNS.has(item.pattern)) {
    return item.pattern;
  }
  const raw = String(item?.config || "");
  const proto = (raw.split("://", 1)[0] || "").toLowerCase();
  let params = {};
  let host = String(item?.host || "");
  try {
    if (proto === "vmess") {
      const payload = raw.slice(8).split("#")[0];
      const json = JSON.parse(atob(payload.replace(/-/g, "+")
        .replace(/_/g, "/")
        .padEnd(Math.ceil(payload.length / 4) * 4, "=")));
      params = Object.fromEntries(Object.entries(json)
        .map(([k, v]) => [k.toLowerCase(), String(v ?? "")]));
      host = host || String(json.add || "");
    } else {
      const u = new URL(raw);
      host = host || decodeURIComponent(u.hostname || "");
      for (const [k, v] of u.searchParams) {
        if (!(k.toLowerCase() in params)) params[k.toLowerCase()] = v;
      }
    }
  } catch { return "unknown"; }
  const param = (...keys) => {
    for (const k of keys) {
      const v = String(params[k] ?? "").trim();
      if (v) return v;
    }
    return "";
  };
  const domainOf = (value) => {
    let v = String(value || "").trim().toLowerCase()
      .split("://").pop().split("/")[0].split("@").pop()
      .replace(/^\[|\]$/g, "");
    if ((v.match(/:/g) || []).length === 1) {
      v = v.slice(0, v.lastIndexOf(":"));
    }
    return v.replace(/\.$/, "");
  };
  const isIp = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || v.includes(":");
  let transport;
  if (proto === "vmess") {
    transport = param("net", "network").toLowerCase();
    if (!transport) {
      const header = param("type").toLowerCase();
      transport = ["none", "http"].includes(header) ? "tcp" : header;
    }
  } else {
    transport = param("type", "network", "net").toLowerCase();
  }
  transport = { websocket: "ws", splithttp: "xhttp",
    "http-upgrade": "httpupgrade", raw: "tcp" }[transport]
    || transport || "tcp";
  if (transport === "tcp") {
    let header = param("headertype").toLowerCase();
    if (proto === "vmess") header = header || param("type").toLowerCase();
    if (header === "http") transport = "http";
  }
  let security = param("security", "tls").toLowerCase();
  if (["1", "true", "yes"].includes(security)) security = "tls";
  if (["0", "false", "no", "none"].includes(security)) security = "";
  let sni = param("sni");
  if (!sni && proto === "trojan") sni = param("peer");
  if (!sni && proto === "vmess") sni = param("host");
  const hostDomain = domainOf(host);
  // Implicit SNI (mirrors run_scan._effective_sni): no explicit
  // SNI + domain host => SNI defaults to the host domain, so
  // domain TCP+TLS without sni= is plain_domain_sni, while a
  // bare-IP host presents no SNI (plain_ip_no_sni).
  if (!sni && hostDomain && !isIp(hostDomain)) sni = hostDomain;
  const sniDomain = domainOf(sni);
  const plainSecurityOk = proto === "trojan"
    ? ["", "tls"].includes(security)
    : ["vless", "vmess"].includes(proto) && security === "tls";
  const sniMatchesHost = Boolean(hostDomain && sniDomain
    && !isIp(hostDomain) && !isIp(sniDomain)
    && (sniDomain === hostDomain
      || sniDomain.endsWith("." + hostDomain)
      || hostDomain.endsWith("." + sniDomain)));
  if (plainSecurityOk && transport === "tcp" && sniMatchesHost) {
    return "plain_domain_sni";
  }
  if (plainSecurityOk && transport === "tcp" && isIp(hostDomain)
      && !sniDomain) {
    return "plain_ip_no_sni";
  }
  if (security === "reality") {
    return transport === "tcp" ? "reality_tcp" : "reality_other";
  }
  if (["ws", "httpupgrade", "xhttp", "grpc"].includes(transport)) {
    return "tls_transport";
  }
  if (proto === "ss") return "ss";
  if (security === "tls" || ["trojan", "vmess"].includes(proto)) {
    return "tls_other";
  }
  return "other";
}

// Ordering rank for personal-test batches: proven plain VLESS/
// Trojan first, VMess plain half a tier below (mirrors
// run_scan.pattern_rank), then SS/TLS lookalikes, WS-family,
// Reality/other last.
export function patternRank(item, pattern) {
  const tier = { plain_domain_sni: 0, plain_ip_no_sni: 1, ss: 2,
    tls_other: 2, tls_transport: 3, reality_tcp: 4,
    reality_other: 4, other: 4, unknown: 4 }[pattern] ?? 4;
  const proto = String(item?.config || "").split("://", 1)[0]
    .toLowerCase();
  return tier < 2 && proto === "vmess" ? tier + 0.5 : tier;
}

export function extractCatalogTestTargets(payload, aliveById = null) {
  if (!aliveById && payload && typeof payload === "object"
      && testTargetsCache.has(payload)) {
    return testTargetsCache.get(payload);
  }
  const rows = [];
  for (const [code, entry] of Object.entries(payload?.countries || {})) {
    const items = catalogEntryItems(entry, code);
    items.forEach((item, i) => {
      const pattern = configPattern(item);
      const rich = aliveById?.get(configJoinKey(item))
        || aliveById?.get(itemId(item)) || null;
      const merged = rich ? { ...item, ...rich, config: item.config,
        alive: isIranQualified(rich) || item.alive,
        display_name: item.display_name } : item;
      rows.push({ item: merged, code, i, pattern,
        rank: patternRank(merged, pattern) });
    });
  }
  // Pattern first, scanner-alive second: an alive Reality/WS
  // config still mostly fails on this connection, while an
  // untested plain config is a better personal-test candidate.
  // (Alive-first filled the early-stop quota with Reality/SS.)
  // Proven-weak alive (quality_band 3) sinks below untested/TCP
  // configs of the same pattern: it already measured slow/dead
  // on the scanner, so it must not eat the early-stop quota.
  const weak = (row) => (row.item.alive
    && qualityBand(row.item) >= 3 ? 1 : 0);
  // Plain domain-SNI first (only shape whose browser TLS probe
  // matches the tunnel SNI); scanner-verified plain at the very
  // front, then plain, then other verified/alive shapes.
  const capable = (row) => scannerVerified(row.item)
    && row.pattern === "plain_domain_sni" ? 0
    : scannerVerified(row.item)
      && row.pattern === "plain_ip_no_sni" ? 1
    : row.pattern === "plain_domain_sni" && isIranQualified(row.item)
      && qualityBand(row.item) < 3 ? 2
    : row.pattern === "plain_domain_sni" && !isIranQualified(row.item) ? 3
    : scannerVerified(row.item) ? 4
    : row.pattern === "plain_domain_sni" ? 5
    : row.pattern === "plain_ip_no_sni" && isIranQualified(row.item) ? 6
    : row.pattern === "plain_ip_no_sni" ? 7
    : isIranQualified(row.item) && row.item.youtube_ok ? 8
    : isIranQualified(row.item) ? 9 : 10;
  rows.sort((a, b) =>
    (capable(a) - capable(b)) ||
    (a.rank - b.rank) ||
    (weak(a) - weak(b)) ||
    (Number(Boolean(b.item.alive)) - Number(Boolean(a.item.alive))) ||
    (Number(Boolean(b.item.tcp_only)) - Number(Boolean(a.item.tcp_only))) ||
    (-(effectiveSpeed(a.item)) + effectiveSpeed(b.item)) ||
    ((TYPE_RANK[a.item.type] ?? 9) - (TYPE_RANK[b.item.type] ?? 9)));
  const targets = []; const seen = new Set();
  const hostCount = new Map();
  for (const { item, code, i, pattern } of rows) {
    const hpParsed = parseConfigHostPort(item);
    if (!hpParsed || !isBrowserTestable(item, hpParsed.port)) continue;
    const id = itemId(item);
    const hp = `${hpParsed.host}:${hpParsed.port}`;
    if (seen.has(id) || seen.has(hp)) continue;
    if ((hostCount.get(hpParsed.host) || 0) >= 4) continue;
    seen.add(id); seen.add(hp);
    hostCount.set(hpParsed.host,
      (hostCount.get(hpParsed.host) || 0) + 1);
    targets.push({ id, ref: `${code}.${i}`, host: hpParsed.host,
      port: hpParsed.port, pattern,
      name: item.display_name || "کانفیگ", country: code,
      type: item.type || "other",
      alive: isIranQualified(item),
      youtube_ok: item.youtube_ok === true,
      https_ok: item.https_ok === true,
      quality_band: qualityBand(item),
      scanner_verified: scannerVerified(item),
      speed_mbps: effectiveSpeed(item) >= 0
        ? effectiveSpeed(item) : null });
  }
  if (!aliveById && payload && typeof payload === "object") {
    testTargetsCache.set(payload, targets);
  }
  return targets;
}
export function resolveCatalogRef(payload, ref, expectedId) {
  const m = /^([A-Z?]{2})\.(\d+)$/.exec(String(ref || ""));
  if (!m) return null;
  const item = catalogEntryItems(payload?.countries?.[m[1]], m[1])[Number(m[2])];
  if (!item || (expectedId && itemId(item) !== expectedId)) return null;
  return item;
}


// ---- Personal-test quality scoring (shared page + server) ----
// A browser fetch(no-cors) to https://host:port/ can prove only:
//  * "tls": it RESOLVED => TCP + TLS handshake with a certificate
//    valid for the host + an HTTP response (opaque, any status).
//  * "answered": it REJECTED after a plausible network delay =>
//    something answered (TCP RST / TLS alert / cert mismatch /
//    non-TLS server closing). That is weak evidence: a closed
//    port, an SS/Reality server rejecting a TLS hello, a DNS
//    failure and an injected RST all look like this. The old
//    probe counted every reject under 1800ms as "ok" ranked by
//    that time, so the fastest rejects (dead/SS/Reality/filtered
//    endpoints) outranked real TLS handshakes -- "ping good,
//    config weak". Fast rejects are now failures, answered
//    rejects need a confirming second sample and carry large
//    evidence+pattern penalties, and ranking uses a quality
//    score (effective ms), never raw reject time. Throughput
//    cannot be measured without credentials and is not claimed.
// These functions are injected verbatim into the test page
// (probeScoringSource) so page and server scoring cannot drift.
export const PROBE_FAST_REJECT_MS = 60;
export const PROBE_SLOW_ANSWERED_MS = 1600;
export const PROBE_LEGACY_PENALTY_MS = 900;
export function classifyProbeSample(resolved, ms, timedOut) {
  if (resolved) return "tls";
  if (timedOut) return "timeout";
  if (!(ms >= PROBE_FAST_REJECT_MS)) return "fast_reject";
  if (ms > PROBE_SLOW_ANSWERED_MS) return "slow_reject";
  return "answered";
}
export function probePatternPenalty(pattern) {
  // Learned on میلاد's connection: plain TCP+TLS works (domain
  // SNI best, then IP/no-SNI); SS/WS/gRPC/Reality mostly fail.
  return { plain_domain_sni: 0, plain_ip_no_sni: 60,
    tls_other: 180, ss: 260, tls_transport: 320,
    reality_tcp: 380, reality_other: 380,
    other: 300, unknown: 300 }[pattern] ?? 300;
}
export function scoreProbeSamples(pattern, samples, refined) {
  const list = Array.isArray(samples) ? samples : [];
  const ok = list.filter((x) => x && (x.kind === "tls"
    || x.kind === "answered") && Number.isFinite(Number(x.ms)));
  const attempts = list.length;
  const successes = ok.length;
  const loss = attempts ? (attempts - successes) / attempts : 1;
  const evidence = ok.some((x) => x.kind === "tls") ? "tls"
    : successes ? "answered" : "";
  const mixed = evidence === "tls"
    && ok.some((x) => x.kind === "answered");
  // Warm samples (DNS cached; possibly a reused TLS connection)
  // are comparable with each other; the cold first sample mixes
  // DNS in and would inflate jitter / penalise domain hosts.
  const warm = ok.filter((x) => x.warm);
  const timed = (warm.length ? warm : ok).map((x) => Number(x.ms))
    .sort((a, b) => a - b);
  const median = (a) => !a.length ? 0 : a.length % 2
    ? a[Math.floor(a.length / 2)]
    : (a[a.length / 2 - 1] + a[a.length / 2]) / 2;
  const ms = Math.round(median(timed));
  const jitter = timed.length > 1
    ? Math.round(timed[timed.length - 1] - timed[0]) : 0;
  const pass = successes > 0 && loss <= 0.5
    && (evidence !== "answered" || successes >= 2)
    && (!refined || successes >= 2);
  const score = Math.min(10000, Math.round(ms
    + (evidence === "tls" ? 0 : 220)
    + probePatternPenalty(pattern)
    + Math.min(180, jitter * 0.4)
    + loss * 500
    + (refined ? 0 : 120)
    + (mixed ? 80 : 0)));
  return { pass, evidence, ms, jitter, loss: Math.round(loss * 100) / 100,
    successes, attempts, score };
}
// Server-side recompute from the summary fields a report carries
// (the client's own score is never trusted for storage order).
export function scoreProbeSummary(pattern, r) {
  const evidence = r?.evidence === "answered" ? "answered" : "tls";
  const ms = Math.max(0, Math.min(10000, Math.round(Number(r?.ms) || 0)));
  const jitter = Math.max(0, Math.min(5000,
    Math.round(Number(r?.jitter) || 0)));
  const loss = Math.max(0, Math.min(1, Number(r?.loss) || 0));
  const successes = Math.max(0, Math.min(20,
    Math.floor(Number(r?.successes) || 0)));
  const refined = Boolean(r?.refined);
  const pass = ms >= 3 && loss <= 0.5
    && (evidence !== "answered" || successes >= 2)
    && (!refined || successes >= 2);
  const score = Math.min(10000, Math.round(ms
    + (evidence === "tls" ? 0 : 220)
    + probePatternPenalty(pattern)
    + Math.min(180, jitter * 0.4)
    + loss * 500
    + (refined ? 0 : 120)));
  return { pass, evidence, ms, jitter, loss, successes, refined, score };
}
// Stored entries from before quality scoring have only a raw
// (often fast-reject) ms; demote them below verified entries
// instead of letting a 20ms reject top the list for 14 days.
export function storedScore(entry) {
  const score = Number(entry?.score);
  if (Number.isFinite(score) && score > 0) return score;
  return (Number(entry?.ms) || 0) + PROBE_LEGACY_PENALTY_MS;
}
export function qualityLabelFa(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return "";
  return n < 450 ? "عالی" : n < 700 ? "خوب"
    : n < 1000 ? "متوسط" : "ضعیف";
}
function probeScoringSource() {
  return [
    `var PROBE_FAST_REJECT_MS=${PROBE_FAST_REJECT_MS};`,
    `var PROBE_SLOW_ANSWERED_MS=${PROBE_SLOW_ANSWERED_MS};`,
    `var PROBE_LEGACY_PENALTY_MS=${PROBE_LEGACY_PENALTY_MS};`,
    classifyProbeSample.toString(),
    probePatternPenalty.toString(),
    scoreProbeSamples.toString(),
    storedScore.toString(),
    qualityLabelFa.toString(),
  ].join("\n");
}

// Ports browsers refuse to fetch (Chrome unsafe-port list): a
// probe there rejects in ~0ms locally and proves nothing, so
// such configs are untestable from the page, not "fast".
export const BROWSER_BLOCKED_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53,
  69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115,
  117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512,
  513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587,
  601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659,
  4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
  6669, 6697, 10080,
]);
// UDP protocols (Hysteria2/TUIC): a TCP/TLS probe to their port
// only measures the host's RST, never the tunnel. Exclude them
// from browser targets instead of ranking that RST as a pass.
export function isBrowserTestable(item, port) {
  if (BROWSER_BLOCKED_PORTS.has(Number(port))) return false;
  const type = String(item?.type || "").toLowerCase();
  const proto = String(item?.protocol
    || String(item?.config || "").split("://", 1)[0]).toLowerCase();
  return !["hysteria2", "hy2", "tuic"].includes(type)
    && !["hysteria2", "hy2", "tuic"].includes(proto);
}

export function testPageHtml(apiBase = "") {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>تست از اینترنت من</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
:root{--bg:#0b1020;--card:rgba(255,255,255,.06);--line:rgba(255,255,255,.12);
--txt:#eef2ff;--muted:#9aa7c7;--acc:#38bdf8;--acc2:#a78bfa;--ok:#34d399;--bad:#fb7185;--warn:#fbbf24}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;font-family:system-ui,Tahoma,sans-serif;color:var(--txt);line-height:1.9;
background:radial-gradient(900px 500px at 85% -10%,rgba(56,189,248,.28),transparent 60%),
radial-gradient(800px 500px at 0% 0%,rgba(167,139,250,.25),transparent 55%),var(--bg);
min-height:100vh;padding:18px 14px 40px}
.wrap{max-width:640px;margin:0 auto;animation:fade .5s ease both}
@keyframes fade{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes pop{from{opacity:0;transform:translateY(6px) scale(.98)}to{opacity:1;transform:none}}
h1{font-size:24px;margin:6px 0 2px;letter-spacing:-.3px}
.sub{color:var(--muted);margin:0 0 14px;font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;
padding:16px;margin:12px 0;backdrop-filter:blur(10px);box-shadow:0 12px 32px rgba(0,0,0,.35)}
.warn{border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.08)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.muted{color:var(--muted)}
button{width:100%;font-size:18px;font-weight:700;padding:15px;border:0;border-radius:16px;
background:linear-gradient(135deg,var(--acc),var(--acc2));color:#fff;cursor:pointer;
box-shadow:0 10px 24px rgba(56,189,248,.35);transition:transform .15s,opacity .15s}
button:active{transform:scale(.98)}button:disabled{background:#2a3350;color:var(--muted);box-shadow:none}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:12px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:10px;text-align:center}
.stat b{display:block;font-size:20px;font-variant-numeric:tabular-nums}
.stat span{color:var(--muted);font-size:12px}
.ringWrap{display:flex;align-items:center;gap:16px}
.ring{width:92px;height:92px;flex:0 0 auto;transform:rotate(-90deg)}
.ring circle{fill:none;stroke-width:9;stroke-linecap:round}
.ring .bgc{stroke:rgba(255,255,255,.12)}
.ring .fgc{stroke:url(#grad);stroke-dasharray:251.3;stroke-dashoffset:251.3;transition:stroke-dashoffset .3s ease}
.ringBox{position:relative;width:92px;height:92px;flex:0 0 auto}
.ringTxt{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;
font-weight:800;font-size:18px;font-variant-numeric:tabular-nums}
.bar{height:10px;background:rgba(255,255,255,.1);border-radius:99px;overflow:hidden;margin:12px 0 4px}
.bar>i{display:block;height:100%;width:0;border-radius:99px;
background:linear-gradient(90deg,var(--acc),var(--ok));transition:width .25s ease}
.row{display:flex;align-items:center;gap:10px;padding:10px 8px;border-bottom:1px solid var(--line);animation:pop .3s ease both}
.row:last-child{border-bottom:0}
.rank{width:30px;height:30px;flex:0 0 auto;border-radius:10px;display:flex;align-items:center;justify-content:center;
background:rgba(56,189,248,.15);color:var(--acc);font-weight:800;font-size:13px}
.row.top3 .rank{background:linear-gradient(135deg,#f59e0b,#fbbf24);color:#231a02}
.meta{flex:1;min-width:0}.meta .nm{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:600}
.badges{display:flex;gap:6px;flex-wrap:wrap;margin-top:2px}
.badge{font-size:11px;line-height:1.6;padding:1px 8px;border-radius:99px;
background:rgba(255,255,255,.08);border:1px solid var(--line);color:var(--muted)}
.badge.cc{color:var(--acc);border-color:rgba(56,189,248,.4)}
.ping{font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:800;color:var(--ok)}
.ping.mid{color:var(--warn)}.ping.slow{color:var(--bad)}
b.num{font-variant-numeric:tabular-nums}
.foot{font-size:13px;color:var(--muted)}
.cfg{font-size:11px;direction:ltr;text-align:left;word-break:break-all;color:var(--muted);
background:rgba(0,0,0,.25);border:1px solid var(--line);border-radius:10px;padding:8px;margin:6px 0}
.copyBtn{width:auto;font-size:13px;padding:7px 16px;border-radius:10px;box-shadow:none;margin:2px 0 10px}
.passedRow{padding:10px 8px;border-bottom:1px solid var(--line)}
.passedRow:last-child{border-bottom:0}
details{margin:2px 0}summary{cursor:pointer;color:var(--acc);font-size:13px}
.phaseNote{font-size:13px;color:var(--muted);margin-top:6px}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body><div class="wrap">
<h1>📶 تست کانفیگ‌ها از اینترنت تو</h1>
<p class="sub">بهترین کانفیگ‌ها روی اینترنت خودت، مرتب‌شده بر اساس کیفیت اتصال (نه فقط پینگ).
تست دو مرحله‌ایه: اول همه چک می‌شن، بعد بهترین‌ها چند بار دوباره سنجیده می‌شن تا پایداری‌شون معلوم بشه.
سرعت دانلود از مرورگر قابل سنجش نیست و ادعایی درباره‌ش نمی‌کنیم.</p>
<div class="card warn"><b>قبل از شروع:</b><br>
🔴 <b>VPN رو خاموش کن</b> تا تست روی اینترنت واقعی خودت انجام بشه.<br>
✅ پروکسی تلگرام (MTProto) رو لازم نیست خاموش کنی؛ اون فقط ترافیک خود تلگرام رو می‌بره و روی این صفحه و تست‌ها اثری نداره.<br>
🧪 نتیجه‌ها همون‌طور که میان ذخیره می‌شن؛ اگه وسط تست صفحه رو ببندی، قبول‌شده‌های تا اون لحظه از دست نمی‌رن.
📱 تا تموم شدن تست، همین صفحه رو باز نگه دار و صفحه گوشی رو خاموش نکن.</div>
<div class="card"><div id="exit" class="muted">در حال بررسی خروجی اینترنت تو…</div>
<div id="count" class="muted"></div></div>
<button id="start">🚀 شروع تست</button>
<div class="stats" id="stats" hidden>
<div class="stat"><b class="num" id="stDone">۰</b><span>تست‌شده</span></div>
<div class="stat"><b class="num ok" id="stOk">۰</b><span>موفق ✅</span></div>
<div class="stat"><b class="num" id="stBest">—</b><span>بهترین کیفیت</span></div></div>
<div class="card" id="progressCard" hidden>
<div class="ringWrap">
<div class="ringBox"><svg class="ring" viewBox="0 0 92 92">
<defs><linearGradient id="grad" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#38bdf8"/><stop offset="1" stop-color="#34d399"/></linearGradient></defs>
<circle class="bgc" cx="46" cy="46" r="40"/><circle class="fgc" id="ringFg" cx="46" cy="46" r="40"/></svg>
<div class="ringTxt" id="ringTxt">۰٪</div></div>
<div>پیشرفت: <b class="num" id="done">۰</b> از <b class="num" id="total">۰</b>
<br>موفق: <b class="num ok" id="okCount">۰</b>
<div id="status" class="muted" aria-live="polite"></div>
<div id="phaseNote" class="phaseNote"></div></div></div>
<div class="bar" role="progressbar" aria-label="پیشرفت تست" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="bar"><i id="barFill"></i></div></div>
<div class="card" id="resultsCard" hidden><b>🏆 بهترین‌ها روی اینترنت تو (کیفیت اتصال)</b>
<div class="phaseNote">عدد ms زمان اتصال مرورگر تو به سروره (DNS+TCP+TLS)، نه پینگ v2ray و نه سرعت دانلود. رسیدن مرورگر به سرور ثابت نمی‌کنه تونل کار می‌کنه؛ فقط کانفیگ «✅ تأییدشده» (تونل+یوتیوب اسکنر + TLS تکراری از اینترنت تو) قابل اعتماده و بقیه ممکنه پینگ ندن.
«TLS کامل ✅» یعنی اتصال امن واقعاً برقرار شد؛ «فقط پاسخ سرور ⚠️» یعنی سرور جواب داد ولی TLS کامل ثابت نشد و رتبه‌ش پایین‌تره.</div>
<div id="results"></div></div>
<div class="card" id="passedCard" hidden><b>کانفیگ‌های تست تو (تأییدشده اول، تأییدنشده جدا) <span class="num" id="passedCount"></span></b>
<div class="phaseNote">لینک ساب همهٔ قبول‌شده‌ها رو داره و برای وارد کردن توی برنامه کافیه؛ کپی تکی هر کانفیگ هم اینجاست.</div>
<div id="personalSub" class="muted" style="word-break:break-all"></div>
<div id="passedList"></div></div>
<p class="foot">این صفحه از مرورگر خودت به سرورهای کانفیگ وصل می‌شه (سرورها آی‌پی تو رو می‌بینن).
اگه از داخل ربات بازش کرده باشی، نتیجه با آیدی تلگرامت (به‌صورت هش‌شده) ذخیره می‌شه تا دکمه
«۵۰ تای برتر اینترنت من» بهترین‌های خودت رو بفرسته؛ وگرنه فقط آمار کلی ثبت می‌شه.</p>
</div><script>
var API=${JSON.stringify(String(apiBase)).replaceAll("<", "\\u003c")};
var batch=null,running=false;
${probeScoringSource()}
function sleepMs(ms){return new Promise(function(res){setTimeout(res,ms);});}
var $=function(id){return document.getElementById(id);};
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){
 return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
var FA='۰۱۲۳۴۵۶۷۸۹';function fa(n){return String(n).replace(/[0-9]/g,function(d){return FA[d];});}
var sessionToken=new URLSearchParams(location.search).get('t')||'';
function getInitData(){
 try{if(window.Telegram&&window.Telegram.WebApp&&window.Telegram.WebApp.initData)return window.Telegram.WebApp.initData;}catch(e){}
 try{var h=new URLSearchParams(location.hash.replace(/^#/,''));return h.get('tgWebAppData')||'';}catch(e){return '';}
}
function fetchT(url,opts,ms){
 var c=new AbortController();var to=setTimeout(function(){
  try{c.abort(new Error('timeout'));}catch(e){c.abort();}},ms||12000);
 opts=opts||{};opts.signal=c.signal;
 return fetch(url,opts).finally(function(){clearTimeout(to);});
}
async function loadBatch(){
 var res=null,lastErr=null;
 for(var i=0;i<3&&!res;i++){
  try{res=await fetchT(API+'/api/test-batch?offset=0&limit=150',{cache:'no-store'},12000);
   if(!res.ok)throw new Error('batch '+res.status);}
  catch(e){lastErr=e;res=null;
   $('exit').innerHTML='⏳ اتصال به سرور تست کند است؛ دوباره تلاش می‌کنم ('+(i+1)+' از ۳)…';
   if(i<2)await sleepMs(1000*(i+1));}
 }
 if(!res)throw lastErr||new Error('batch');
 if(!res.ok)throw new Error('batch '+res.status);
 batch=await res.json();
 if(!batch.targets||!batch.targets.length)throw new Error('empty');
 var ex=batch.exit||{};
 $('exit').innerHTML='خروجی اینترنت تو: <b>'+esc(ex.country||'?')+'</b>'+
  (ex.org||ex.asn?' — '+esc(ex.org||('ASN '+ex.asn)):'')+
  (ex.asn&&ex.org?' (ASN '+esc(ex.asn)+')':'');
 $('count').textContent=fa(batch.total||0)+' کانفیگ یکتا از همه منابع آماده‌ست'+((batch.total||0)>2000?'؛ توی هر تست ۲۰۰۰ تای اول (ساده‌های TCP+TLS جلوتر) تست می‌شن.':' (دسته‌ای و سریع تست می‌شن).');
 if(ex.country&&ex.country!=='IR'){
  $('exit').innerHTML+='<br><span class="bad">⚠️ خروجی تو ایران نیست (VPN روشنه؟)؛ نتیجه ثبت نمی‌شه. VPN رو خاموش کن و صفحه رو دوباره باز کن.</span>';
  $('start').disabled=true;return false;}
 $('start').disabled=!(batch.targets&&batch.targets.length);
 return true;
}
async function probeOnce(t,timeoutMs,warm){
 // One sample. Resolved opaque fetch = TCP+TLS(valid cert for
 // host)+HTTP response. Rejected = only "something answered"
 // at best; fast rejects (RST injection/DNS/closed port) and
 // slow rejects are failures, never a fast "ping".
 var t0=performance.now();var timedOut=false;
 try{
  var c=new AbortController();
  var to=setTimeout(function(){timedOut=true;c.abort();},timeoutMs||1800);
  try{await fetch('https://'+(t.host.includes(':')?'['+t.host+']':t.host)+':'+t.port+'/',{mode:'no-cors',cache:'no-store',signal:c.signal});}
  finally{clearTimeout(to);}
  var ms=Math.round(performance.now()-t0);
  return {kind:classifyProbeSample(true,ms,false),ms:ms,warm:!!warm};
 }catch(e){
  var ms2=Math.round(performance.now()-t0);
  return {kind:classifyProbeSample(false,ms2,timedOut),ms:ms2,warm:!!warm};
 }
}
function applyScore(r,refined){
 var q=scoreProbeSamples(r.pattern,r.sampleList,refined);
 r.ms=q.ms;r.score=q.score;r.evidence=q.evidence;r.jitter=q.jitter;
 r.loss=q.loss;r.successes=q.successes;r.samples=q.attempts;
 r.refined=!!refined;
 r.outcome=q.pass?'ok':(q.successes?'unstable'
  :(r.sampleList.some(function(x){return x.kind==='fast_reject';})
    ?'fast_reject'
    :(r.sampleList.some(function(x){return x.kind==='slow_reject';})
      ?'slow_reject':'timeout')));
 return r;
}
async function probeTarget(t){
 // host/port stay in the page only (for the refinement pass);
 // report() sends id/ref/pattern/outcome/quality fields only.
 var r={id:t.id,ref:t.ref||'',pattern:t.pattern,name:t.name,
  country:t.country,type:t.type,host:t.host,port:t.port,sampleList:[],
  scanner_alive:!!t.alive,youtube_ok:!!t.youtube_ok,
  speed_mbps:t.speed_mbps,quality_band:t.quality_band,
  scanner_verified:!!t.scanner_verified};
 var first=await probeOnce(t,2500,false);
 r.sampleList.push(first);
 // "Answered" is weak evidence: confirm with a second (warm)
 // sample before it can pass or be saved. A resolved TLS
 // handshake is strong enough on its own for discovery.
 if(first.kind==='answered')
  r.sampleList.push(await probeOnce(t,2500,true));
 return applyScore(r,false);
}
function isVerifiedLocal(r){
 var strong=r.evidence==='tls'
  ||(r.evidence==='answered'&&r.pattern==='plain_ip_no_sni');
 return !!(r.scanner_verified&&strong&&r.refined
  &&r.successes>=3&&r.loss<=0.34&&r.score<=1100);}
function personalSort(a,b){
 var va=isVerifiedLocal(a)?0:1,vb=isVerifiedLocal(b)?0:1;
 if(va!==vb)return va-vb;
 var pa=a.pattern==='plain_domain_sni'?0:a.pattern==='plain_ip_no_sni'?1:2;
 var pb=b.pattern==='plain_domain_sni'?0:b.pattern==='plain_ip_no_sni'?1:2;
 if(pa!==pb)return pa-pb;
 return storedScore(a)-storedScore(b);}
function renderResults(okList){
 var top=okList.slice().sort(personalSort).slice(0,50);
 $('stBest').textContent=top.length?qualityLabelFa(storedScore(top[0])):'—';
 $('results').innerHTML=top.map(function(r,i){
  var cls=r.score<450?'ping':(r.score<1000?'ping mid':'ping slow');
  var badges='';
  if(r.country)badges+='<span class="badge cc">'+esc(r.country)+'</span>';
  if(r.type||r.pattern)badges+='<span class="badge">'+esc(r.type||r.pattern)+'</span>';
  badges+='<span class="badge">'+(r.evidence==='tls'?'TLS کامل ✅':'فقط پاسخ سرور ⚠️')+'</span>';
  badges+='<span class="badge">'+(isVerifiedLocal(r)?'✅ تأییدشده (تونل+یوتیوب+TLS)':r.scanner_verified?'⏳ کاندید تأیید (سنجش دقیق مونده)':'🟡 تأییدنشده — ممکنه تو v2ray پینگ نده')+'</span>';
  if(r.youtube_ok)badges+='<span class="badge">▶️ یوتیوب ✅ اسکنر</span>';
  if(r.samples>1)badges+='<span class="badge">'+fa(r.successes)+'/'+fa(r.samples)+' سنجش موفق</span>';
  if(r.jitter>120)badges+='<span class="badge">نوسان '+fa(r.jitter)+'ms</span>';
  if(r.loss>0)badges+='<span class="badge">افت '+fa(Math.round(r.loss*100))+'٪</span>';
  return '<div class="row'+(i<3?' top3':'')+'"><div class="rank">'+fa(i+1)+'</div>'+
   '<div class="meta"><div class="nm">'+esc(r.name)+'</div>'+
   (badges?'<div class="badges">'+badges+'</div>':'')+'</div>'+
   '<span class="'+cls+'">'+fa(r.ms)+'ms · '+esc(qualityLabelFa(r.score))+'</span></div>';}).join('')||
   '<div class="muted">📭 هنوز نتیجه موفقی نیومده؛ تست ادامه داره…</div>';
}
$('start').onclick=async function(){
 if(running)return;
 running=true;$('start').disabled=true;$('start').textContent='⏳ در حال تست…';
 $('progressCard').hidden=false;$('resultsCard').hidden=false;$('stats').hidden=false;
 $('results').innerHTML='<div class="muted">⏳ در حال تست…</div>';
 $('phaseNote').textContent='مرحلهٔ ۱ از ۲: چک سریع کانفیگ‌ها…';
 var okList=[];var done=0;var offset=0;var personal=false;var authNote='';var stored=0;var passedById={};var personalSub='';
 var reportChain=Promise.resolve();var startedAt=Date.now();var lastRender=0;var passedSig='';var scanTotal=0;
 var saveFailed=false;var failedChunks=[];
 var initData=getInitData();
 if(!initData&&!sessionToken)$('status').innerHTML='<span class="bad">⚠️ این صفحه از داخل ربات باز نشده؛ نتیجه شخصی ذخیره نمی‌شه.</span>';
 else $('status').textContent='در حال تست…';
 $('passedCard').onclick=function(e){
  var b=e.target.closest?e.target.closest('[data-copy]'):null;if(!b)return;
  var old=b.textContent;
  function doneCopy(ok){b.textContent=ok?'کپی شد ✅':'کپی نشد؛ متن رو دستی انتخاب کن';
   setTimeout(function(){b.textContent=old;},1800);}
  if(navigator.clipboard&&navigator.clipboard.writeText)
   navigator.clipboard.writeText(b.getAttribute('data-copy'))
    .then(function(){doneCopy(true);},function(){doneCopy(false);});
  else doneCopy(false);
 };
 function renderPassed(){
 var list=Object.values(passedById).sort(function(a,b){
  var va=a.verified?0:1,vb=b.verified?0:1;
  return va-vb||storedScore(a)-storedScore(b);});
 if(!list.length){$('passedCard').hidden=true;passedSig='';return;}
 // Skip identical re-renders: rebuilding up to ~100 config blocks
 // on every save chunk janks probing and wipes copy feedback.
 var sig=personalSub+'|'+list.map(function(x){return x.id+':'+storedScore(x)+':'+x.ms+':'+(x.evidence||'');}).join(',');
 if(sig===passedSig)return;passedSig=sig;
 $('passedCard').hidden=false;
 $('passedCount').textContent='('+fa(list.length)+' تا)';
 $('personalSub').innerHTML=personalSub
  ?'🔗 لینک ساب فقط تأییدشده‌های تو (تأییدنشده‌ها تو ساب نیستن چون ممکنه پینگ ندن):<br><span dir="ltr">'+esc(personalSub)+'</span> '
   +'<button class="copyBtn" data-copy="'+esc(personalSub)+'">کپی ساب</button>':'';
 $('passedList').innerHTML=list.map(function(x,i){
  return '<div class="passedRow"><b>'+fa(i+1)+'. '+esc(x.name||'کانفیگ')+'</b> '
   +'<span class="ok num">'+fa(x.ms)+'ms · '+esc(qualityLabelFa(storedScore(x)))
   +(x.evidence==='tls'?' · TLS کامل ✅':x.evidence==='answered'?' · فقط پاسخ سرور ⚠️':'')
   +(x.verified?' · ✅ تأییدشده':' · 🟡 تأییدنشده')+'</span> '
   +'<button class="copyBtn" data-copy="'+esc(x.config)+'">کپی کانفیگ</button>'
   +'<details><summary>مشاهدهٔ متن کانفیگ</summary>'
   +'<div class="cfg">'+esc(x.config)+'</div></details></div>';}).join('');
}
async function report(reports,isRetry,reportId){
  // Retry transient save failures; a silently dropped chunk
  // used to leave the UI claiming configs were stored. The
  // report_id is stable across retries of one chunk so the
  // store can dedupe a chunk whose response was lost after it
  // was applied (a re-applied discovery failure would otherwise
  // demote twice and delete a passed config).
  for(var attempt=0;attempt<3;attempt++){
   try{
    var httpRes=await fetchT(API+'/api/test-report',{method:'POST',
     headers:{'content-type':'application/json'},
     body:JSON.stringify({initData:initData,token:sessionToken,report_id:reportId||'',reports:reports.map(function(r){
      return {id:r.id,ref:r.ref,pattern:r.pattern,outcome:r.outcome,ms:r.ms,
       evidence:r.evidence,jitter:r.jitter,loss:r.loss,
       successes:r.successes,refined:!!r.refined};})})},15000);
    if(!httpRes.ok)throw new Error('report '+httpRes.status);
    var res=await httpRes.json();
    if(res.auth_note)authNote=res.auth_note;
    if(res.personal){personal=true;stored=res.stored_count||stored;
     if(res.personal_sub_url)personalSub=res.personal_sub_url;
     (res.passed||[]).forEach(function(x){passedById[x.id]=x;});renderPassed();}
    return true;
   }catch(e){if(attempt<2)await sleepMs(800*(attempt+1));}
  }
  saveFailed=true;
  if(!isRetry)failedChunks.push({reports:reports,reportId:reportId||''});
  return false;
 }
 var chunkSeq=0;
 function queueReport(chunk){
  // Serialize saves: concurrent report POSTs can interleave in
  // the store and drop each other's passed configs. Probing is
  // not blocked; chunks save in order in the background.
  var reportId='r'+Date.now().toString(36)+'-'+(++chunkSeq)+'-'
   +Math.random().toString(36).slice(2,10);
  reportChain=reportChain.then(function(){return report(chunk,false,reportId);});
  return reportChain;
 }
 async function retryFailedChunks(){
  if(!failedChunks.length)return;
  var retryChunks=failedChunks.splice(0,failedChunks.length);
  saveFailed=false;
  for(var ci=0;ci<retryChunks.length;ci++)
   await report(retryChunks[ci].reports,true,retryChunks[ci].reportId);
  renderPassed();
 }
 function paintProgress(){
  lastRender=Date.now();
  var pct=scanTotal?Math.min(100,Math.round(done*100/scanTotal)):0;
  $('done').textContent=fa(done);$('okCount').textContent=fa(okList.length);
  $('stDone').textContent=fa(done);$('stOk').textContent=fa(okList.length);
  $('barFill').style.width=pct+'%';$('bar').setAttribute('aria-valuenow',pct);$('ringTxt').textContent=fa(pct)+'٪';
  $('ringFg').style.strokeDashoffset=String(251.3*(1-pct/100));
  renderResults(okList);
 }
 function schedulePaint(){
  // Painting progress + 50 rows on every probe janks the main
  // thread and inflates in-flight probe timings; ~4x/sec is plenty.
  if(Date.now()-lastRender>=250)paintProgress();
 }
 try{
  var skippedBatches=0;
  async function fetchBatchRetry(off){
   // Retry transient failures (incl. our own timeout abort);
   // a single aborted fetch must never kill a long test run.
   var lastErr=null;
   for(var attempt=0;attempt<4;attempt++){
    try{
     var res=await fetchT(API+'/api/test-batch?offset='+off+'&limit=150',
      {cache:'no-store'},20000);
     if(!res.ok)throw new Error('batch '+res.status);
     var data=await res.json();
     if(!data||!Array.isArray(data.targets))throw new Error('batch shape');
     return data;
    }catch(e){lastErr=e;
     $('status').textContent='⏳ گرفتن دسته بعدی کند شد؛ دوباره تلاش می‌کنم ('+(attempt+1)+' از ۴)… نتیجه‌های تا اینجا ذخیره شدن.';
     if(attempt<3)await sleepMs(1000*(attempt+1));}
   }
   throw lastErr||new Error('batch');
  }
  // Resume an interrupted run (same catalog, <30min old) instead
  // of restarting from zero; stored results are already saved.
  try{
   var saved=JSON.parse(localStorage.getItem('muv2test-progress')||'null');
   if(saved&&batch&&saved.generated_at===batch.generated_at
      &&Date.now()-saved.at<1800000&&saved.offset>0&&saved.offset<2000){
    offset=saved.offset;done=saved.done||0;
    $('status').textContent='ادامه تست قبلی از کانفیگ '+fa(done)+' …';
   }
  }catch(e){}
  while(done<2000&&okList.length<300){
   var b=null;
   try{b=await fetchBatchRetry(offset);}
   catch(e){
    // Skip this batch and resume with the next offset; keep
    // every result collected so far and still refine them.
    skippedBatches++;offset+=150;
    $('status').textContent='⚠️ یک دسته کانفیگ نیومد و رد شد؛ تست با دسته بعدی ادامه داره و نتیجه‌های قبلی ذخیره شدن.';
    if(offset>=2000||(scanTotal&&offset>=scanTotal))break;
    continue;
   }
   if(b.exit&&b.exit.country&&b.exit.country!=='IR'){
    await reportChain;
    $('status').innerHTML='<span class="bad">⚠️ خروجی تو ایران نیست (VPN روشنه؟)؛ تست شروع نشد. VPN رو خاموش کن و دوباره امتحان کن.</span>';
    $('start').textContent='🔄 تست دوباره';$('start').disabled=false;running=false;return;}
   var targets=b.targets||[];if(!targets.length)break;
   scanTotal=Math.min(b.total||targets.length,2000);
   $('total').textContent=fa(scanTotal);
   var reports=[];var idx=0;
   async function worker(slot){
    if(slot)await sleepMs(slot*20);
    while(idx<targets.length){
     if(done>=2000||okList.length>=300)break;
     var t=targets[idx++];done++;
     while(document.hidden)await sleepMs(500);
     var r=await probeTarget(t);reports.push(r);
     if(r.outcome==='ok')okList.push(r);
     schedulePaint();
     if(reports.length>=25)queueReport(reports.splice(0,reports.length));
    }
   }
   var workers=[];for(var i=0;i<Math.min(6,targets.length);i++)workers.push(worker(i));
   await Promise.all(workers);
   if(reports.length)queueReport(reports.splice(0,reports.length));
   paintProgress();
   try{localStorage.setItem('muv2test-progress',JSON.stringify(
    {generated_at:b.generated_at,offset:b.next_offset||offset,
     done:done,at:Date.now()}));}catch(e){}
   $('status').textContent='تا اینجا '+fa(done)+' تست، '+fa(okList.length)+' کاندید'+(personal?'، ذخیره‌شده: '+fa(stored):'')+' — '+fa(Math.round((Date.now()-startedAt)/1000))+' ثانیه گذشته…';
   if(b.next_offset==null)break;offset=b.next_offset;
  }
  paintProgress();
  await reportChain;
  // Retry failed phase-1 chunks BEFORE refinement: retrying
  // them after the refined report would resurrect targets
  // refinement just demoted (store keeps the latest report).
  // Chunks that still fail here stay failed (saveFailed) and
  // are not retried again after phase 2.
  await retryFailedChunks();
  if(okList.length){
   // Phase 2: re-probe the top 40 by quality score twice at
   // low concurrency, round-robin. Every sample counts --
   // failures are loss, not silently dropped (the old median
   // of survivors let a 1-of-3 target keep its one fast time).
   // A target that fails refinement is demoted here and in
   // the store (refined failure report), not kept as a pass.
   var top=okList.slice().sort(function(a,b){
    var ca=a.scanner_verified&&(a.evidence==='tls'||a.pattern==='plain_ip_no_sni')?0:a.scanner_verified?1:a.evidence==='tls'?2:3;
    var cb=b.scanner_verified&&(b.evidence==='tls'||b.pattern==='plain_ip_no_sni')?0:b.scanner_verified?1:b.evidence==='tls'?2:3;
    return ca-cb||personalSort(a,b);}).slice(0,60);
   $('start').textContent='⏳ سنجش دقیق‌تر…';
   $('phaseNote').textContent='مرحلهٔ ۲ از ۲: سنجش پایداری '+fa(top.length)+' تای برتر — هر کدوم دو بار دیگه تست می‌شه؛ ناپایدارها از لیست قبول‌شده حذف می‌شن.';
   var refineDone=0;
   for(var pass=0;pass<2;pass++){
    if(pass)await sleepMs(250);
    var ridx=0;
    async function refineWorker(){
     while(ridx<top.length){
      var r=top[ridx++];
      while(document.hidden)await sleepMs(500);
      r.sampleList.push(await probeOnce(r,2500,true));
      refineDone++;
      $('status').textContent='سنجش دقیق‌تر: '+fa(refineDone)+' از '+fa(top.length*2)+' …';
      var rpct=Math.round(refineDone*100/(top.length*2));
      $('barFill').style.width=rpct+'%';$('ringTxt').textContent=fa(rpct)+'٪';
      $('ringFg').style.strokeDashoffset=String(251.3*(1-rpct/100));
     }
    }
    var rworkers=[];for(var j=0;j<Math.min(3,top.length);j++)rworkers.push(refineWorker());
    await Promise.all(rworkers);
   }
   top.forEach(function(r){
    applyScore(r,true);
    if(r.outcome!=='ok')delete passedById[r.id];
   });
   okList=okList.filter(function(r){return r.outcome==='ok';});
   renderResults(okList);renderPassed();
   await queueReport(top);
   renderPassed();
   $('phaseNote').textContent='هر دو مرحله کامل شد.';
  } else $('phaseNote').textContent='';
  // Only chunks queued since the pre-phase-2 retry (the refined
  // report itself) can be in failedChunks here, so this retry
  // cannot resurrect a demoted target. Preserve an earlier
  // saveFailed from phase 1.
  var saveFailedBefore=saveFailed;
  await retryFailedChunks();
  saveFailed=saveFailed||saveFailedBefore;
  paintProgress();
  $('barFill').style.width='100%';$('ringTxt').textContent='۱۰۰٪';
  $('ringFg').style.strokeDashoffset='0';
  try{localStorage.removeItem('muv2test-progress');}catch(e){}
  var verifiedCount=okList.filter(isVerifiedLocal).length;
  var best=okList.length?okList.slice().sort(personalSort)[0]:null;
  var head='✅ تموم شد! '+fa(done)+' تست در '+fa(Math.max(1,Math.round((Date.now()-startedAt)/1000)))+' ثانیه'
   +(best?'، بهترین کیفیت اتصال: '+qualityLabelFa(best.score)+' ('+fa(best.ms)+'ms)':'، هیچ کانفیگی قبول نشد')
   +(skippedBatches?' ('+fa(skippedBatches)+' دسته به‌خاطر خطای شبکه رد شد)':'')
   +' — تأییدشده واقعی: '+fa(verifiedCount)+' تا؛ بقیه تأییدنشده‌ان و ممکنه تو v2ray پینگ ندن. ';
  $('status').innerHTML=esc(head)+(saveFailed
   ?'<span class="bad">⚠️ ذخیرهٔ بخشی از نتیجه‌ها ناموفق بود؛ دوباره تست بگیر تا لیستت کامل بشه. </span>':'')+(personal
   ?fa(stored)+' کانفیگ ذخیره شد؛ فقط تأییدشده‌ها توی ساب شخصی‌ان و توی ربات دکمه «۵۰ تای برتر اینترنت من» تأییدشده‌ها رو اول و تأییدنشده‌ها رو جدا می‌فرسته.'
   :(authNote==='token_expired'?'ولی لینک تستت منقضی شده بود و نتیجه شخصی ذخیره نشد؛ توی ربات /start رو بزن تا دکمه تست تازه بشه و دوباره تست بگیر.':'آمار کلی ثبت شد. برای لیست شخصی، این صفحه رو از دکمه «تست از اینترنت من» داخل ربات باز کن.'));
 }catch(e){await reportChain;$('status').innerHTML='<span class="bad">خطا در تست ('+esc(e&&e.message||e)+')؛ دوباره امتحان کن.</span>';}
 $('start').textContent='🔄 تست دوباره';$('start').disabled=false;running=false;batch=null;
};
if(window.Telegram&&window.Telegram.WebApp){try{window.Telegram.WebApp.ready();window.Telegram.WebApp.expand();}catch(e){}}
loadBatch().catch(function(e){$('exit').innerHTML='<span class="bad">خطا در گرفتن لیست کانفیگ‌ها ('+esc(e&&e.message||e)+')؛ دکمه شروع رو بزن تا دوباره تلاش بشه.</span>';$('start').disabled=false;});
</script></body></html>`;
}
const CORS = { "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type",
  // Targets/exit country and personal results must never be
  // served from a browser or intermediary cache.
  "cache-control": "no-store",
  "x-content-type-options": "nosniff" };
export async function handleTestBatch(request, env, fetchImpl = fetch) {
  const exit = { country: request.cf?.country || "",
    asn: request.cf?.asn ? String(request.cf.asn) : "",
    org: request.cf?.asOrganization || "" };
  const url = new URL(request.url);
  const offset = Math.max(0,
    Math.floor(Number(url.searchParams.get("offset"))) || 0);
  const rawLimit = url.searchParams.get("limit");
  const parsedLimit = rawLimit == null ? 300 : Math.floor(Number(rawLimit));
  const limit = Math.min(500, Math.max(1,
    Number.isFinite(parsedLimit) ? parsedLimit : 300));
  try {
    const [catalog, alivePayload] = await Promise.all([
      fetchCatalog(env, fetchImpl),
      fetchAliveCatalog(env, fetchImpl).catch(() => ({ items: [] }))]);
    const aliveById = new Map();
    for (const i of alivePayload.items || []) {
      const key = configJoinKey(i);
      if (key && !aliveById.has(key)) aliveById.set(key, i);
      if (!aliveById.has(itemId(i))) aliveById.set(itemId(i), i);
      if (i?.id && !aliveById.has(String(i.id))) {
        aliveById.set(String(i.id), i);
      }
    }
    let all = extractCatalogTestTargets(catalog, aliveById);
    if (!all.length) {
      all = extractTestTargets(alivePayload, 2000);
    }
    const targets = all.slice(offset, offset + limit);
    return Response.json({ targets, exit, total: all.length, offset,
      next_offset: offset + targets.length < all.length
        ? offset + targets.length : null,
      generated_at: catalog.generated_at || null }, { headers: CORS });
  } catch {
    // 503 (not empty 200): the page retries this batch, then
    // skips it and resumes with the next offset instead of
    // ending the whole test and losing the run.
    return Response.json({ targets: [], exit, total: 0, offset,
      next_offset: null, error: "catalog_unavailable" },
      { status: 503, headers: CORS });
  }
}

export async function handleTestReport(request, env, fetchImpl = fetch) {
  let body;
  try {
    const text = await request.text();
    if (text.length > 262144) {
      return Response.json({ ok: false }, { status: 413, headers: CORS });
    }
    body = JSON.parse(text);
  } catch {
    return Response.json({ ok: false }, { status: 400, headers: CORS });
  }
  let reports = (Array.isArray(body?.reports) ? body.reports : [])
    .slice(0, 500)
    .map((r) => ({
      id: /^[A-Za-z0-9_-]{1,64}$/.test(String(r?.id || "")) ? String(r.id) : "",
      ref: /^[A-Z?]{2}\.\d+$/.test(String(r?.ref || "")) ? String(r.ref) : "",
      pattern: FEEDBACK_PATTERNS.has(r?.pattern) ? r.pattern : "unknown",
      outcome: ["ok", "fast_reject", "slow_reject", "unstable",
        "timeout"].includes(r?.outcome) ? r.outcome : "timeout",
      ms: Math.max(0, Math.min(10000, Math.round(Number(r?.ms) || 0))),
      evidence: r?.evidence === "answered" ? "answered" : "tls",
      jitter: Math.max(0, Math.min(5000,
        Math.round(Number(r?.jitter) || 0))),
      loss: Math.max(0, Math.min(1, Number(r?.loss) || 0)),
      successes: Math.max(0, Math.min(20,
        Math.floor(Number(r?.successes)
          || (r?.outcome === "ok" ? 1 : 0)))),
      refined: Boolean(r?.refined),
    }));
  // One result per target: repeated ids in one report would
  // inflate the aggregate stats and the user's tested count.
  {
    const seenReports = new Set();
    reports = reports.filter((r) => {
      const key = r.id || r.ref || `${r.pattern}:${r.outcome}`;
      if (seenReports.has(key)) return false;
      seenReports.add(key);
      return true;
    });
  }
  const asn = request.cf?.asn ? String(request.cf.asn) : "unknown";
  const country = request.cf?.country || "";
  if (country && country !== "IR") {
    // Reject before any catalog fetch/config resolution.
    return Response.json({ ok: true, recorded: 0, personal: false,
                           note: "non-ir", country }, { headers: CORS });
  }
  // Resolve configs server-side from the catalog ref; the
  // browser never receives config links/credentials. The true
  // pattern also comes from the catalog item, not the client,
  // so pattern penalties/aggregates cannot be mislabelled.
  if (reports.some((r) => r.ref)) {
    try {
      const catalog = await fetchCatalog(env, fetchImpl);
      reports = reports.map((r) => {
        if (!r.ref) return r;
        const item = resolveCatalogRef(catalog, r.ref, r.id);
        if (!item) return r;
        const base = { ...r, pattern: configPattern(item),
          scanner_alive: isIranQualified(item),
          youtube_ok: item.youtube_ok === true,
          https_ok: item.https_ok === true,
          quality_band: qualityBand(item),
          speed_mbps: effectiveSpeed(item) >= 0
            ? effectiveSpeed(item) : null };
        return r.outcome === "ok" ? { ...base, config: item.config,
          name: item.display_name || "", country: item.country_code || "",
          type: item.type || "" } : base;
      });
    } catch { /* ids still stored; catalog join fallback in bot */ }
  }
  if (reports.some((r) => r.outcome === "ok")) {
    try {
      const payload = await fetchAliveCatalog(env, fetchImpl);
      const byId = new Map();
      for (const i of payload.items || []) {
        const key = configJoinKey(i);
        if (key && !byId.has(key)) byId.set(key, i);
        if (!byId.has(itemId(i))) byId.set(itemId(i), i);
        if (i?.id && !byId.has(String(i.id))) byId.set(String(i.id), i);
      }
      reports = reports.map((r) => {
        if (r.outcome !== "ok") return r;
        const item = byId.get(configJoinKey(r.config || ""))
          || byId.get(r.id);
        return item ? { ...r, config: r.config || item.config,
          pattern: configPattern(item),
          scanner_alive: isIranQualified(item) || r.scanner_alive,
          youtube_ok: item.youtube_ok === true || r.youtube_ok,
          https_ok: item.https_ok === true || r.https_ok,
          quality_band: Math.min(qualityBand(item),
            r.quality_band ?? 9),
          speed_mbps: Math.max(effectiveSpeed(item),
            r.speed_mbps ?? -1) >= 0
            ? Math.max(effectiveSpeed(item), r.speed_mbps ?? -1) : null,
          name: r.name || item.display_name || "",
          country: r.country || item.country_code || "",
          type: r.type || item.type || item.pattern || "" } : r;
      });
    } catch { /* keep id-only */ }
  }
  // Recompute quality server-side; an implausible "ok" (0-2ms,
  // single answered sample, majority loss) is downgraded, never
  // stored as a pass.
  reports = reports.map((r) => {
    if (r.outcome !== "ok") return r;
    const summary = scoreProbeSummary(r.pattern, r);
    if (!summary.pass) {
      return { ...r, outcome: r.ms < 3 ? "fast_reject" : "unstable",
        config: undefined };
    }
    return { ...r, score: summary.score, evidence: summary.evidence };
  });
  // Personal results only with a valid Telegram WebApp identity;
  // otherwise the report is aggregate-only (anonymous fallback).
  let userHash = "";
  const identity = await validateTelegramInitData(
    body?.initData, env.TELEGRAM_BOT_TOKEN);
  if (identity) {
    userHash = await hashUserId(
      identity.userId, env.TELEGRAM_WEBHOOK_SECRET || "");
  } else {
    userHash = (await verifyTestSessionToken(env, body?.token)) || "";
  }
  const stub = proxyStoreStub(env);
  if (!stub) return Response.json({ ok: false }, { status: 503, headers: CORS });
  const res = await stub.fetch("https://proxy-store/browser-report", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ reports, asn, user_hash: userHash,
      report_id: /^[A-Za-z0-9_-]{8,64}$/
        .test(String(body?.report_id || ""))
        ? String(body.report_id) : "" }),
  });
  const data = await res.json().catch(() => ({}));
  const personal = Boolean(userHash && data.stored_user);
  let personalSubUrl = "";
  if (personal) {
    const exp = Math.floor(Date.now() / 1000) + 30 * 24 * 3600;
    personalSubUrl = await issuePersonalSubUrl(env, userHash);
  }
  const authNote = !userHash && body?.token ? "token_expired" : "";
  return Response.json({ ok: res.ok, recorded: data.recorded ?? reports.length,
                         personal,
                         stored_count: data.stored_count || 0,
                         auth_note: authNote,
                         personal_sub_url: personalSubUrl,
                         passed: personal ? reports
                           .filter((r) => r.outcome === "ok" && r.config)
                           .map((r) => ({ id: r.id, ms: r.ms,
                             score: r.score, evidence: r.evidence,
                             pattern: r.pattern, config: r.config,
                             scanner_alive: Boolean(r.scanner_alive),
                             youtube_ok: Boolean(r.youtube_ok),
                             speed_mbps: r.speed_mbps ?? null,
                             quality_band: r.quality_band ?? null,
                             refined: Boolean(r.refined),
                             successes: r.successes, loss: r.loss,
                             verified: isVerifiedPersonal(r),
                             name: r.name || "", country: r.country || "",
                             type: r.type || "" })) : [] },
                       { status: res.ok ? 200 : 502, headers: CORS });
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(handleScheduled(env).catch(() => {}));
  },
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.length > 1
      ? url.pathname.replace(/\/+$/, "") : url.pathname;
    const headOnly = request.method === "HEAD";
    const stripBody = (res) => headOnly
      ? new Response(null, { status: res.status, headers: res.headers })
      : res;
    if ((request.method === "GET" || headOnly) && path === "/status.json") {
      return stripBody(Response.json(
        publicStatus(await getStoreStatus(env)),
        { headers: { "cache-control": "no-store",
                     "x-content-type-options": "nosniff" } }));
    }
    if ((request.method === "GET" || headOnly) && path.startsWith("/sub/")) {
      return stripBody(await handleSubscription(request, env));
    }
    if ((request.method === "GET" || headOnly) && path === "/test") {
      return stripBody(new Response(testPageHtml(), {
        headers: { "content-type": "text/html; charset=utf-8",
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer" } }));
    }
    if ((request.method === "GET" || headOnly)
        && path === "/api/test-batch") {
      return stripBody(await handleTestBatch(request, env));
    }
    if (request.method === "OPTIONS" && path.startsWith("/api/test-")) {
      return new Response(null, { headers: CORS });
    }
    if (request.method === "POST" && path === "/api/test-report") {
      return handleTestReport(request, env);
    }
    if (request.method === "GET" || headOnly) {
      return stripBody(new Response(
        "Iran config scanner webhook is running.", {
          headers: { "content-type": "text/plain; charset=utf-8",
            "x-content-type-options": "nosniff" },
        }));
    }
    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }
    if (request.method === "POST" && path === "/api/owner-register") {
      // Scanner (GitHub Actions) registers the owner's chat id:
      // signed with the bot token, which only the scanner and
      // this Worker hold. No id is ever returned.
      let body;
      try { body = await request.json(); } catch { body = null; }
      const chatId = String(body?.chat_id ?? "");
      const sig = String(body?.sig || "");
      if (!env.TELEGRAM_BOT_TOKEN || !/^-?\d+$/.test(chatId)
          || !/^[0-9a-f]{64}$/.test(sig)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const expected = bytesToHex(await hmacSha256(
        textEncoder.encode(env.TELEGRAM_BOT_TOKEN), `owner:${chatId}`));
      if (!timingSafeEqualStr(expected, sig)) {
        return Response.json({ ok: false }, { status: 403 });
      }
      const ok = await setStoredAdminId(env, chatId);
      return Response.json({ ok }, { status: ok ? 200 : 503 });
    }
    const expectedSecret = env.TELEGRAM_WEBHOOK_SECRET || "";
    if (!expectedSecret) {
      // Fail closed: without the secret anyone could POST forged
      // updates impersonating any user and harvest personal subs.
      return new Response("Webhook secret not configured", { status: 503 });
    }
    const actual = request.headers.get("x-telegram-bot-api-secret-token") || "";
    let diff = actual.length ^ expectedSecret.length;
    for (let i = 0; i < expectedSecret.length; i += 1) {
      diff |= expectedSecret.charCodeAt(i) ^ (actual.charCodeAt(i) || 0);
    }
    if (diff !== 0) {
      return new Response("Forbidden", { status: 403 });
    }
    let update;
    try {
      const text = await request.text();
      if (text.length > 1000000) {
        return new Response("Payload too large", { status: 413 });
      }
      update = JSON.parse(text);
    } catch (_error) {
      return new Response("Bad JSON", { status: 400 });
    }
    try {
      await handleUpdate(update, env, fetch, ctx);
    } catch (_error) {
      // Return 200 after a handler failure so Telegram does not retry
      // the same update repeatedly; details stay out of the response.
      return Response.json({ ok: false });
    }
    return Response.json({ ok: true });
  },
};
