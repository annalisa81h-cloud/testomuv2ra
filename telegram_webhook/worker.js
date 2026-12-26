// Telegram bottom-button webhook for the hourly Iran config scanner.
//
// Deploy as a Cloudflare Worker. Required secrets:
//   TELEGRAM_BOT_TOKEN
//   GITHUB_TOKEN                 (fine-grained PAT, Contents: read only)
//   TELEGRAM_WEBHOOK_SECRET      (same value passed to setWebhook)
// Required vars:
//   GITHUB_OWNER, GITHUB_REPO
// Optional vars:
//   GITHUB_BRANCH=main
//   TOP10_PATH=latest_top10.json
//   ALLOWED_CHAT_IDS=123,456     (optional allowlist)
//   ALLOWED_USER_IDS=123,456     (optional allowlist)
// If both ALLOWED_* vars are empty/unset, anyone who opens the bot
// (owner + friends) can use /start and the button. If either is
// set, only listed chat/user IDs are allowed. The hourly scan
// notification is separate: GitHub sends it only to the owner's
// TELEGRAM_CHAT_ID secret. Webhook secret validation always applies
// when TELEGRAM_WEBHOOK_SECRET is set.
//
// GitHub Actions sends a count-only hourly notification with a
// persistent bottom reply keyboard, but Actions cannot receive
// Telegram updates. This Worker is the always-on piece that reads
// latest_top10.json from the private repo and sends the latest stored
// configs when the bottom button (or an old inline button) is pressed.
// Pressing the config button never starts a new scan. Proxies are
// precomputed every 6 hours by the cron trigger (scheduled
// handler) into the PROXY_STORE Durable Object; the proxy button
// serves the stored list instantly.

const CALLBACK_DATA = "top10";
const BUTTON_TEXT = "دریافت ۱۰ کانفیگ برتر";
const PROXY_BUTTON_TEXT = "پروکسی";
const COUNTRIES_BUTTON_TEXT = "کشورها";
const TEST_BUTTON_TEXT = "تست از اینترنت من";
const DEFAULT_TEST_PAGE_URL = "https://iran-config-scanner-bot.annalisa81h.workers.dev/test";
const COUNTRY_CODES = ["US","GB","DE","FR","FI","NL","CA","SE","CH","TR"];
const PROXY_CHANNELS = ["lazzzyturtle", "iMTProto", "proxy_teIegram", "iRoProxy"];
// Field results: most working proxies came from lazzzyturtle, so it
// gets 3x candidate slots and a ranking bonus; other channels stay
// represented (best of each reserved in the stored list).
const PROXY_CHANNEL_WEIGHTS = { lazzzyturtle: 3 };
const PROXY_CANDIDATE_LIMIT = 36;
const PROXY_PROBES = 5;  // Iran eyeball probes per proxy, majority req.
// Proxies are precomputed by the Worker's cron trigger every 6
// hours and stored in a Durable Object, so the button answers
// instantly. A stored list older than this is served immediately
// while a background refresh runs.
const PROXY_STALE_MS = 6.5 * 60 * 60 * 1000;
// Bootstrap seed injected only into the deployed copy on first
// deploy; the Durable Object is the durable store afterwards.
const SEED_PROXIES = null;

export function inlineKeyboard() {
  // Kept so inline buttons on old hourly messages still work after
  // the webhook is deployed.
  return {
    inline_keyboard: [[{ text: BUTTON_TEXT, callback_data: CALLBACK_DATA }]],
  };
}

export function replyKeyboard(env = {}) {
  // Persistent keyboard at the bottom of the chat. Pressing it sends
  // BUTTON_TEXT as a normal message.
  return {
    keyboard: [[{ text: BUTTON_TEXT }, { text: PROXY_BUTTON_TEXT }],
               [{ text: COUNTRIES_BUTTON_TEXT },
                { text: TEST_BUTTON_TEXT, web_app: { url: env.TEST_PAGE_URL || DEFAULT_TEST_PAGE_URL } }]],
    resize_keyboard: true,
    is_persistent: true,
  };
}

const FEEDBACK_PATTERNS = new Set([
  "plain_domain_sni", "plain_ip_no_sni", "reality_tcp",
  "reality_other", "tls_transport", "tls_other", "ss", "other",
  "lazzzyturtle", "iMTProto", "proxy_teIegram", "iRoProxy",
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
  const items = Array.isArray(payload?.items) ? payload.items.slice(0, 10) : [];
  if (items.length === 0) {
    return ["فعلاً کانفیگی در آخرین اسکن پیدا نشده. بعد از اسکن ساعتی بعدی دوباره دکمه رو بزن."];
  }
  const generated = payload.generated_at || "نامشخص";
  const fallbackNote = payload.selection_mode === "fallback_unknown"
    ? "\n⚠️ هیچ کانفیگ کاملاً تأییدشده‌ای پیدا نشد؛ این‌ها گزینه‌های جایگزین با وضعیت نامشخص‌اند."
    : "";
  const messages = [
    `🏆 <b>${items.length} کانفیگ برتر</b>\nآخرین اسکن: <code>${escapeHtml(generated)}</code>${fallbackNote}`,
  ];
  for (const item of items) {
    const speed = item.speed_mbps == null
      ? "سرعت نامشخص"
      : `${Number(item.speed_mbps).toFixed(2)} Mbps`;
    const latency = item.latency_ms == null
      ? "?ms"
      : `${Math.round(Number(item.latency_ms))}ms`;
    messages.push(
      `<b>${escapeHtml(item.rank)}. ${escapeHtml(item.display_name || item.name || "کانفیگ")}</b>\n` +
      `${iranLabel(item.iran_status)} — ${latency} — ${speed}\n` +
      `<code>${escapeHtml(item.config || "")}</code>`,
    );
  }
  return messages;
}

export function countryKeyboard(payload) {
  const countries = payload?.countries || {};
  const rows = [];
  let row = [];
  for (const code of COUNTRY_CODES) {
    const entry = countries[code] || {};
    const count = entry.count ?? entry.items?.length ?? 0;
    row.push({
      text: `${entry.flag || ""} ${entry.name_fa || code} (${count})`.trim(),
      callback_data: `country:${code}`,
    });
    if (row.length === 2) { rows.push(row); row = []; }
  }
  if (row.length) rows.push(row);
  return { inline_keyboard: rows };
}

export function formatCountryMessages(payload, code) {
  const entry = payload?.countries?.[code];
  const items = Array.isArray(entry?.items) ? entry.items.slice(0, 10) : [];
  if (!items.length) {
    return [`برای ${entry?.flag || ""} ${entry?.name_fa || code} فعلاً کانفیگ تأییدشده‌ای در آخرین اسکن نیست؛ بعد از اسکن بعدی دوباره امتحان کن.`];
  }
  const header = `${entry.flag || ""} <b>${items.length} کانفیگ ${escapeHtml(entry.name_fa || code)}</b>\nآخرین اسکن: <code>${escapeHtml(payload.generated_at || "نامشخص")}</code>`;
  return [header, ...formatTop10Messages({ items }).slice(1)];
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

async function telegram(env, method, payload, fetchImpl = fetch) {
  const response = await fetchImpl(
    `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.ok === false) {
    throw new Error(`Telegram ${method} failed (${response.status})`);
  }
  return data;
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

export function extractProxyLinks(html, channel) {
  const text = decodeHtmlEntities(html);
  const found = [];
  const seen = new Set();
  const re = /(?:https?:\/\/(?:t\.me|telegram\.me)\/proxy|tg:\/\/proxy)\?[^\s"'<>]+/gi;
  for (const match of text.matchAll(re)) {
    const raw = match[0].replace(/[),.;]+$/, "");
    try {
      const url = new URL(raw.replace(/^tg:\/\//i, "https://t.me/"));
      const server = (url.searchParams.get("server") || "").trim();
      const port = Number(url.searchParams.get("port"));
      const secret = (url.searchParams.get("secret") || "").trim();
      if (!server || !Number.isInteger(port) || port < 1 || port > 65535 || !secret) continue;
      const key = `${server.toLowerCase()}:${port}:${secret.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      found.push({
        channel, server, port, secret, sni: fakeTlsSni(secret),
        link: `https://t.me/proxy?server=${encodeURIComponent(server)}&port=${port}&secret=${encodeURIComponent(secret)}`,
      });
    } catch { /* ignore malformed links */ }
  }
  // t.me/s lists messages oldest -> newest; newest proxies first.
  return found.reverse();
}

export function balancedProxyCandidates(byChannel, limit = PROXY_CANDIDATE_LIMIT) {
  // Weighted round-robin: lazzzyturtle (index 0 / weight 3) gets
  // three slots per round, others one each, newest first per
  // channel, deduped by server:port:secret.
  const out = [];
  const seen = new Set();
  const cursor = byChannel.map(() => 0);
  const weights = byChannel.map((list) =>
    PROXY_CHANNEL_WEIGHTS[list[0]?.channel] || 1);
  while (out.length < limit) {
    let added = false;
    for (let c = 0; c < byChannel.length && out.length < limit; c += 1) {
      for (let w = 0; w < weights[c] && out.length < limit; w += 1) {
        while (cursor[c] < byChannel[c].length) {
          const item = byChannel[c][cursor[c]];
          cursor[c] += 1;
          const key = `${item.server.toLowerCase()}:${item.port}:${item.secret.toLowerCase()}`;
          if (seen.has(key)) continue;
          seen.add(key); out.push(item); added = true;
          break;
        }
      }
    }
    if (!added) break;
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

async function globalpingMeasurement(fetchImpl, body, deadline) {
  const createdRes = await fetchWithTimeout(fetchImpl, "https://api.globalping.io/v1/measurements", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json", "user-agent": "iran-config-scanner-webhook" },
    body: JSON.stringify(body),
  }, Math.max(1000, deadline - Date.now()));
  if (createdRes.status === 429) { const e = new Error("rate_limited"); e.rateLimited = true; throw e; }
  if (!createdRes.ok) return null;
  const created = await createdRes.json().catch(() => null);
  if (!created?.id || created.probesCount === 0) return null;
  while (Date.now() < deadline) {
    await sleep(1200);
    const res = await fetchWithTimeout(fetchImpl,
      `https://api.globalping.io/v1/measurements/${encodeURIComponent(created.id)}`,
      { headers: { accept: "application/json", "user-agent": "iran-config-scanner-webhook" } },
      Math.max(1000, deadline - Date.now()));
    if (res.status === 429) { const e = new Error("rate_limited"); e.rateLimited = true; throw e; }
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    const results = Array.isArray(data?.results) ? data.results : [];
    const states = results.map((entry) => {
      const r = entry?.result || {};
      const status = String(r.status || "").toLowerCase();
      if (["in-progress", "in_progress", "pending", ""].includes(status) && !r.stats && !r.timings) return null;
      const rtts = Array.isArray(r.timings) ? r.timings.map((t) => t?.rtt).filter((x) => typeof x === "number") : [];
      if (rtts.length) return { ok: true, rtt: Math.min(...rtts) };
      if (r.timings && typeof r.timings === "object" && r.timings.tls != null) return { ok: true, rtt: r.timings.total ?? null };
      if (typeof r.statusCode === "number") return { ok: true, rtt: null };
      if (typeof r.stats?.rcv === "number") return { ok: r.stats.rcv > 0, rtt: null };
      if (status === "finished") return { ok: false, rtt: null };
      return null;
    });
    const done = states.filter(Boolean);
    if (String(data?.status || "").toLowerCase() !== "in-progress" || (done.length && done.length === states.length)) {
      if (!done.length) return null;
      const rtts = done.filter((x) => x.ok && x.rtt != null).map((x) => x.rtt);
      return { ok: done.filter((x) => x.ok).length, tested: done.length,
               latency: rtts.length ? Math.min(...rtts) : null };
    }
  }
  return null;
}

function globalpingBody(proxy, tls = false, eyeball = true) {
  const location = eyeball
    ? { country: "IR", tags: ["eyeball-network"], limit: PROXY_PROBES }
    : { country: "IR", limit: PROXY_PROBES };
  if (tls) {
    const request = { method: "HEAD", path: "/" };
    if (proxy.sni) request.host = proxy.sni;
    return { type: "http", target: proxy.server, locations: [location], timeout: 10,
      inProgressUpdates: true,
      measurementOptions: { protocol: "HTTPS", port: proxy.port, request } };
  }
  return { type: "ping", target: proxy.server, locations: [location], timeout: 10,
    inProgressUpdates: true,
    measurementOptions: { protocol: "TCP", port: proxy.port, packets: 2 } };
}

export function proxyMajority(tcp) {
  // Majority of Iran eyeball probes, at least 3 successes
  // (e.g. 3/5, 4/5, 3/3). 2/5 or 2/3 is not confirmation.
  return Boolean(tcp && tcp.tested >= 3 && tcp.ok >= 3
    && tcp.ok * 2 > tcp.tested);
}

export function proxyScore(p) {
  const rounds = [p.tcp, p.tcp2].filter((t) => t?.tested);
  const ok = rounds.reduce((a, t) => a + t.ok, 0);
  const tested = rounds.reduce((a, t) => a + t.tested, 0);
  const latency = Math.min(
    ...rounds.map((t) => t.latency ?? 9999));
  return (tested ? (ok / tested) * 100 : 0)
    + (p.tls?.tested ? (p.tls.ok / p.tls.tested) * 25 : 0)
    + (PROXY_CHANNEL_WEIGHTS[p.channel] ? 8 : 0)
    - Math.min(25, (latency === 9999 ? 300 : latency) / 20);
}

export async function testProxiesFromIran(candidates, fetchImpl = fetch) {
  const deadline = Date.now() + 90000;
  let rateLimited = false;
  const tested = [];
  const passCount = () => tested.filter((p) => proxyMajority(p.tcp)).length;
  async function probeBatch(batch, tls = false, eyeball = true) {
    await Promise.all(batch.map(async (proxy, j) => {
      await sleep(j * 300);
      try {
        const result = await globalpingMeasurement(
          fetchImpl, globalpingBody(proxy, tls, eyeball), deadline);
        if (tls) proxy.tls = result;
        else if (proxy.tcp && eyeball) proxy.tcp2 = result;
        else { proxy.tcp = result; if (result) proxy.iranScope = eyeball ? "eyeball" : "any"; }
      } catch (e) {
        if (e.rateLimited) rateLimited = true;
        if (tls) proxy.tls = null;
        else if (!proxy.tcp) proxy.tcp = null;
      }
    }));
  }
  // Round 1: 5 Iran eyeball probes, majority required. Weighted
  // candidate order means lazzzyturtle is tested first/deepest;
  // stop once enough pass to spare probe budget for retests.
  for (let i = 0; i < candidates.length && !rateLimited; i += 5) {
    if (passCount() >= 14) break;
    const batch = candidates.slice(i, i + 5)
      .map((proxy) => ({ ...proxy, tcp: null, tcp2: null }));
    tested.push(...batch);
    await probeBatch(batch);
  }
  // Probe-unavailable (tcp null) is not "filtered": retry once with
  // any Iran probe, still 5 probes + majority.
  if (!rateLimited && passCount() < 10) {
    const unknown = tested.filter((p) => !p.tcp).slice(0, 10);
    for (let i = 0; i < unknown.length && !rateLimited; i += 5) {
      await probeBatch(unknown.slice(i, i + 5), false, false);
    }
  }
  let passing = tested.filter((p) => proxyMajority(p.tcp));
  for (const p of passing) p.score = proxyScore(p);
  passing.sort((a, b) => b.score - a.score
    || (a.tcp.latency ?? 9999) - (b.tcp.latency ?? 9999));
  // Round 2: retest top candidates with 5 fresh eyeball probes;
  // only majority-again proxies are stored (rate-limit/unavailable
  // retest keeps round-1 result, marked by missing tcp2).
  const retest = passing.slice(0, 14);
  for (let i = 0; i < retest.length && !rateLimited; i += 5) {
    await probeBatch(retest.slice(i, i + 5));
  }
  passing = passing.filter((p) => !p.tcp2 || proxyMajority(p.tcp2));
  // Fake-TLS (ee) proxies: TLS/SNI handshake evidence, top 6.
  const tlsTargets = passing.filter((p) => p.sni).slice(0, 6);
  for (let i = 0; i < tlsTargets.length && !rateLimited; i += 5) {
    await probeBatch(tlsTargets.slice(i, i + 5), true);
  }
  for (const p of passing) p.score = proxyScore(p);
  passing.sort((a, b) => b.score - a.score
    || (Math.min(a.tcp.latency ?? 9999, a.tcp2?.latency ?? 9999)
        - Math.min(b.tcp.latency ?? 9999, b.tcp2?.latency ?? 9999)));
  // Keep others represented: best of each non-lazzzyturtle channel
  // reserved, remaining slots by score (lazzzyturtle-weighted).
  const selected = [];
  for (const channel of PROXY_CHANNELS.slice(1)) {
    const best = passing.find((p) => p.channel === channel);
    if (best) selected.push(best);
  }
  for (const p of passing) {
    if (selected.length >= 10) break;
    if (!selected.includes(p)) selected.push(p);
  }
  selected.sort((a, b) => b.score - a.score);
  return { selected: selected.slice(0, 10), tested: tested.length,
           passing: passing.length, rateLimited,
           unavailable: tested.filter((p) => !p.tcp).length };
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

export function formatProxyMessages(result) {
  const items = result.selected || result.items || [];
  if (!items.length) {
    return [result.rateLimited || result.unavailable
      ? "تست پروکسی از ایران موقتاً در دسترس نیست؛ چند دقیقه دیگه دوباره دکمه پروکسی رو بزن."
      : "از آخرین پروکسی‌های کانال‌ها هیچ‌کدوم از پروب‌های ایران تأیید نشدن. بعداً دوباره امتحان کن."];
  }
  const age = proxyAgeText(result.generated_at);
  const messages = [`🔌 <b>${items.length} پروکسی تأییدشده از ایران</b>${age ? `\n${age}` : ""}\nروی هر لینک بزن تا در تلگرام وصل بشه:`];
  items.forEach((p, i) => {
    const latencies = [p.tcp?.latency, p.tcp2?.latency]
      .filter((x) => x != null);
    const latency = latencies.length
      ? ` — ${Math.round(Math.min(...latencies))}ms` : "";
    const tls = p.tls?.tested ? ` — TLS ${p.tls.ok}/${p.tls.tested}` : "";
    const rounds = p.tcp2?.tested
      ? `${p.tcp.ok}/${p.tcp.tested} + تأیید دوباره ${p.tcp2.ok}/${p.tcp2.tested}`
      : `${p.tcp.ok}/${p.tcp.tested}`;
    messages.push(`<b>${i + 1}.</b> 🇮🇷✅ ${rounds} ${p.iranScope === "any" ? "پروب ایران" : "پروب خانگی ایران"}${latency}${tls} — @${escapeHtml(p.channel)}\n<a href="${escapeHtml(p.link)}">اتصال پروکسی ${i + 1}</a>`);
  });
  if (items.length < 10) messages.push(`فقط ${items.length} پروکسی از تست ایران رد شدن؛ با پروکسی فیلترشده پرش نکردم.`);
  return messages;
}

async function fetchChannelProxies(fetchImpl) {
  const byChannel = await Promise.all(PROXY_CHANNELS.map(async (channel) => {
    try {
      const res = await fetchWithTimeout(fetchImpl, `https://t.me/s/${channel}`, {
        headers: { "user-agent": "Mozilla/5.0 iran-config-scanner-webhook" },
      }, 12000);
      if (!res.ok) return [];
      return extractProxyLinks(await res.text(), channel);
    } catch { return []; }
  }));
  return byChannel;
}

export async function refreshProxies(fetchImpl = fetch) {
  const byChannel = await fetchChannelProxies(fetchImpl);
  const candidates = balancedProxyCandidates(byChannel);
  const result = candidates.length
    ? await testProxiesFromIran(candidates, fetchImpl)
    : { selected: [], tested: 0, passing: 0, rateLimited: false, unavailable: 0 };
  return {
    generated_at: new Date().toISOString(),
    items: result.selected.map((p) => ({
      channel: p.channel, link: p.link, iranScope: p.iranScope,
      tcp: p.tcp, tcp2: p.tcp2 || null, tls: p.tls || null,
      score: p.score,
    })),
    tested: result.tested, passing: result.passing,
    rateLimited: result.rateLimited, unavailable: result.unavailable || 0,
  };
}

// Durable Object holding the latest precomputed proxy list and
// aggregate feedback counts (per list type + pattern/channel only;
// no user/chat IDs, hosts or credentials are stored).
export class ProxyStore {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "PUT" && path.endsWith("/latest")) {
      const payload = await request.json();
      await this.state.storage.put("latest", payload);
      return Response.json({ ok: true, count: payload.items?.length || 0 });
    }
    if (request.method === "POST" && path.endsWith("/feedback")) {
      const { listType, pattern, verdict } = await request.json();
      if (!["config", "proxy"].includes(listType)
          || !FEEDBACK_PATTERNS.has(pattern)
          || !["ok", "bad"].includes(verdict)) {
        return Response.json({ ok: false }, { status: 400 });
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
      const reports = Array.isArray(body?.reports) ? body.reports.slice(0, 25) : [];
      const asn = String(body?.asn || "unknown").slice(0, 16);
      const agg = (await this.state.storage.get("browser_agg")) || {};
      for (const r of reports) {
        const pattern = FEEDBACK_PATTERNS.has(r?.pattern) ? r.pattern : "unknown";
        const key = `${pattern}|${asn}`;
        agg[key] = agg[key] || { n: 0, ok: 0, ms_total: 0 };
        agg[key].n += 1;
        if (r?.outcome === "ok") { agg[key].ok += 1; agg[key].ms_total += Math.min(10000, Number(r.ms) || 0); }
      }
      await this.state.storage.put("browser_agg", agg);
      return Response.json({ ok: true, recorded: reports.length });
    }
    if (path.endsWith("/status")) {
      const payload = await this.state.storage.get("latest");
      const feedback = (await this.state.storage.get("feedback")) || {};
      return Response.json({
        ok: true,
        proxy_count: payload?.items?.length || 0,
        proxy_generated_at: payload?.generated_at || null,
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
  const res = await stub.fetch("https://proxy-store/latest", {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.ok;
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

// Aggregate-only public status for autonomous health checks:
// proxy count/age, feedback totals per pattern/channel, and
// browser-test results merged by pattern (ASN stripped). No
// hosts, credentials, user/chat IDs or proxy links.
export function publicStatus(storeStatus) {
  const browserByPattern = {};
  for (const [key, agg] of Object.entries(storeStatus?.browser_agg || {})) {
    const pattern = key.split("|")[0];
    const cur = browserByPattern[pattern] || { n: 0, ok: 0 };
    cur.n += agg.n || 0; cur.ok += agg.ok || 0;
    browserByPattern[pattern] = cur;
  }
  return {
    ok: true,
    proxy_count: storeStatus?.proxy_count || 0,
    proxy_generated_at: storeStatus?.proxy_generated_at || null,
    feedback: storeStatus?.feedback || {},
    browser_by_pattern: browserByPattern,
  };
}

export function formatStatusMessage(top10, storeStatus, now = Date.now()) {
  const lines = ["📊 <b>وضعیت اسکنر</b>"];
  if (top10) {
    lines.push(`کانفیگ‌ها: ${top10.items?.length || 0} — آخرین اسکن: <code>${escapeHtml(top10.generated_at || "نامشخص")}</code>`);
  } else {
    lines.push("کانفیگ‌ها: آخرین اسکن در دسترس نیست");
  }
  if (storeStatus?.proxy_generated_at) {
    const age = proxyAgeText(storeStatus.proxy_generated_at, now);
    lines.push(`پروکسی‌ها: ${storeStatus.proxy_count || 0}${age ? ` — ${age}` : ""}`);
  } else {
    lines.push("پروکسی‌ها: هنوز لیست ذخیره‌شده‌ای نیست");
  }
  const feedback = storeStatus?.feedback || {};
  const totals = { config: { ok: 0, bad: 0 }, proxy: { ok: 0, bad: 0 } };
  for (const [key, counts] of Object.entries(feedback)) {
    const listType = key.split(":")[0];
    if (totals[listType]) {
      totals[listType].ok += counts.ok || 0;
      totals[listType].bad += counts.bad || 0;
    }
  }
  lines.push(`بازخورد کانفیگ: ✅ ${totals.config.ok} / ❌ ${totals.config.bad}`);
  lines.push(`بازخورد پروکسی: ✅ ${totals.proxy.ok} / ❌ ${totals.proxy.bad}`);
  const byPattern = Object.entries(feedback)
    .filter(([, c]) => (c.ok || 0) + (c.bad || 0) > 0)
    .sort((a, b) => (b[1].ok + b[1].bad) - (a[1].ok + a[1].bad))
    .slice(0, 8)
    .map(([key, c]) => `${escapeHtml(key)}: ✅${c.ok || 0}/❌${c.bad || 0}`);
  if (byPattern.length) lines.push(byPattern.join("\n"));
  return lines.join("\n");
}

export async function handleScheduled(env, fetchImpl = fetch) {
  const payload = await refreshProxies(fetchImpl);
  // Keep the previous list if this run found nothing confirmed.
  const stored = await storeProxies(env, payload);
  return { ok: true, count: payload.items.length, stored };
}

async function sendProxyPayload(env, chatId, payload, fetchImpl) {
  const messages = formatProxyMessages(payload);
  const items = payload.items || [];
  for (let i = 0; i < messages.length; i += 1) {
    // Header keeps bottom keyboard; each proxy item carries
    // aggregate feedback buttons for its channel.
    const item = items[i - 1];
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: messages[i], parse_mode: "HTML",
      disable_web_page_preview: true,
      reply_markup: item
        ? feedbackKeyboard("proxy", item.channel)
        : replyKeyboard(env),
    }, fetchImpl);
  }
  return { ok: true, action: "proxy", count: items.length };
}

async function sendProxies(env, chatId, fetchImpl, ctx) {
  try {
    const stored = await getStoredProxies(env);
    if (stored?.items?.length) {
      const ageMs = Date.now() - Date.parse(stored.generated_at || 0);
      if (!(ageMs < PROXY_STALE_MS) && ctx?.waitUntil) {
        // Serve instantly, refresh in the background for next time.
        ctx.waitUntil(handleScheduled(env, fetchImpl).catch(() => {}));
      }
      return await sendProxyPayload(env, chatId, stored, fetchImpl);
    }
    // Nothing stored yet (first ever press): test live once, store
    // the result, and every later press is instant.
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "در حال گرفتن آخرین پروکسی‌ها و تست از ایران…",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    const payload = await refreshProxies(fetchImpl);
    await storeProxies(env, payload).catch(() => false);
    return await sendProxyPayload(env, chatId, payload, fetchImpl);
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم پروکسی‌ها رو بگیرم یا تست کنم. چند دقیقه دیگه دوباره امتحان کن.",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    return { ok: false, action: "proxy_error" };
  }
}

async function fetchGithubJson(env, filePath, fetchImpl = fetch) {
  if (!env.GITHUB_OWNER || !env.GITHUB_REPO || !env.GITHUB_TOKEN) {
    throw new Error("GitHub webhook settings are incomplete");
  }
  const response = await fetchImpl(githubContentsUrl(env, filePath), {
    headers: {
      accept: "application/vnd.github.raw+json",
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      "x-github-api-version": "2022-11-28",
      "user-agent": "iran-config-scanner-webhook",
    },
  });
  if (!response.ok) {
    throw new Error(`GitHub fetch failed (${response.status})`);
  }
  return response.json();
}

async function fetchLatestTop10(env, fetchImpl = fetch) {
  return fetchGithubJson(env, env.TOP10_PATH || "latest_top10.json", fetchImpl);
}

async function fetchByCountry(env, fetchImpl = fetch) {
  try {
    return await fetchGithubJson(
      env, env.BY_COUNTRY_PATH || "latest_by_country.json", fetchImpl);
  } catch (_error) {
    // Fallback: country lists embedded in latest_top10.json.
    const top10 = await fetchLatestTop10(env, fetchImpl);
    if (!top10.countries) throw _error;
    return { generated_at: top10.generated_at,
             counts: top10.country_counts || {},
             countries: top10.countries };
  }
}

async function sendConfigMessages(env, chatId, messages, items, fetchImpl) {
  for (let i = 0; i < messages.length; i += 1) {
    const item = items[i - 1];
    await telegram(env, "sendMessage", {
      chat_id: chatId, text: messages[i], parse_mode: "HTML",
      disable_web_page_preview: true,
      reply_markup: item
        ? feedbackKeyboard("config", item.pattern || "unknown")
        : replyKeyboard(env),
    }, fetchImpl);
  }
}

async function sendLatestTop10(env, chatId, fetchImpl) {
  try {
    const payload = await fetchLatestTop10(env, fetchImpl);
    const items = Array.isArray(payload.items)
      ? payload.items.slice(0, 10) : [];
    await sendConfigMessages(
      env, chatId, formatTop10Messages(payload), items, fetchImpl);
    return { ok: true, action: "top10", count: items.length };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم آخرین لیست رو از گیت‌هاب بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    return { ok: false, action: "top10_error" };
  }
}

async function sendCountries(env, chatId, fetchImpl) {
  try {
    const payload = await fetchByCountry(env, fetchImpl);
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "کشور موردنظرت رو انتخاب کن (عدد داخل پرانتز = تعداد کانفیگ تأییدشده آخرین اسکن):",
      reply_markup: countryKeyboard(payload),
    }, fetchImpl);
    return { ok: true, action: "countries" };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "لیست کشورها هنوز ساخته نشده؛ بعد از اسکن ساعتی بعدی دوباره دکمه کشورها رو بزن.",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    return { ok: false, action: "countries_error" };
  }
}

async function sendCountry(env, chatId, code, fetchImpl) {
  try {
    const payload = await fetchByCountry(env, fetchImpl);
    const items = (payload.countries?.[code]?.items || []).slice(0, 10);
    await sendConfigMessages(
      env, chatId, formatCountryMessages(payload, code), items, fetchImpl);
    return { ok: true, action: "country", code, count: items.length };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم لیست این کشور رو بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    return { ok: false, action: "country_error", code };
  }
}

async function sendStatus(env, chatId, fetchImpl) {
  let top10 = null;
  try { top10 = await fetchLatestTop10(env, fetchImpl); } catch { /* shown as unavailable */ }
  const storeStatus = await getStoreStatus(env);
  await telegram(env, "sendMessage", {
    chat_id: chatId,
    text: formatStatusMessage(top10, storeStatus),
    parse_mode: "HTML",
    disable_web_page_preview: true,
    reply_markup: replyKeyboard(env),
  }, fetchImpl);
  return { ok: true, action: "status" };
}

export async function handleUpdate(update, env, fetchImpl = fetch, ctx = null) {
  const message = update?.message;
  const callback = update?.callback_query;

  if (message?.text && /^\/start(?:@\w+)?(?:\s|$)/.test(message.text)) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "برای کانفیگ یا پروکسی، دکمه‌های پایین صفحه رو بزن:",
      reply_markup: replyKeyboard(env),
    }, fetchImpl);
    return { ok: true, action: "start" };
  }

  // Bottom reply-keyboard button: Telegram sends its label as text.
  if (message?.text?.trim() === BUTTON_TEXT) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendLatestTop10(env, chatId, fetchImpl);
  }

  if (message?.text?.trim() === COUNTRIES_BUTTON_TEXT ||
      /^\/countries(?:@\w+)?(?:\s|$)/.test(message?.text || "")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendCountries(env, chatId, fetchImpl);
  }

  if (/^\/status(?:@\w+)?(?:\s|$)/.test(message?.text || "")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendStatus(env, chatId, fetchImpl);
  }

  if (message?.text?.trim() === PROXY_BUTTON_TEXT ||
      /^\/proxy(?:@\w+)?(?:\s|$)/.test(message?.text || "")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendProxies(env, chatId, fetchImpl, ctx);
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
    await recordFeedback(env, feedback);
    await telegram(env, "answerCallbackQuery", {
      callback_query_id: callback.id,
      text: feedback.verdict === "ok"
        ? "ممنون! ثبت شد ✅" : "ممنون! ثبت شد، کمک می‌کنه بهترش کنیم.",
    }, fetchImpl);
    return { ok: true, action: "feedback", ...feedback };
  }

  const countryMatch = /^country:([A-Z]{2})$/.exec(callback?.data || "");
  if (countryMatch && COUNTRY_CODES.includes(countryMatch[1])) {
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
    return sendCountry(env, chatId, countryMatch[1], fetchImpl);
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
      text: "دارم آخرین کانفیگ‌ها رو می‌فرستم…",
    }, fetchImpl);
    return sendLatestTop10(env, chatId, fetchImpl);
  }

  return { ok: true, ignored: true };
}


export function extractTestTargets(payload) {
  const items = Array.isArray(payload?.items) ? payload.items.slice(0, 10) : [];
  const targets = [];
  for (const item of items) {
    try {
      const u = new URL(String(item.config || ""));
      const host = u.hostname;
      const port = Number(u.port || 443);
      if (!host || !(port > 0 && port < 65536)) continue;
      if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.)/.test(host)) continue;
      targets.push({ host, port,
        pattern: FEEDBACK_PATTERNS.has(item.pattern) ? item.pattern : "unknown",
        name: String(item.display_name || item.name || "کانفیگ").slice(0, 40) });
    } catch { /* skip unparseable */ }
  }
  return targets;
}

export function testPageHtml() {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تست از اینترنت من</title>
<style>body{font-family:system-ui,sans-serif;margin:20px;line-height:1.9}button{font-size:18px;padding:12px 24px;border-radius:12px}</style>
</head><body>
<h2>تست کانفیگ‌ها از اینترنت تو</h2>
<p>این صفحه از مرورگر خودت به سرورهای کانفیگ وصل می‌شه تا ببینیم روی اپراتور تو باز هستن یا نه.
فقط نتیجه کلی (موفق/ناموفق و زمان) ثبت می‌شه؛ اسم و آیدی تلگرامت ذخیره نمی‌شه.
سرورها آی‌پی تو رو می‌بینن.</p>
<p><b>مهم:</b> VPN رو خاموش کن تا تست روی اینترنت واقعی خودت انجام بشه.
پروکسی تلگرام (MTProto) رو لازم نیست خاموش کنی؛ اون فقط ترافیک خود تلگرام رو می‌بره و روی این صفحه و تست‌ها اثری نداره.</p>
<p id="exit"></p>
<button id="start">شروع تست</button>
<pre id="log"></pre>
<script>
const log=(t)=>{document.getElementById('log').textContent+=t+"\\n";};
async function probe(t){
  const t0=performance.now();
  try{
    const c=new AbortController(); const to=setTimeout(()=>c.abort(),5000);
    await fetch('https://'+t.host+':'+t.port+'/',{mode:'no-cors',cache:'no-store',signal:c.signal});
    clearTimeout(to);
    return {pattern:t.pattern,outcome:'ok',ms:Math.round(performance.now()-t0)};
  }catch(e){
    const ms=Math.round(performance.now()-t0);
    return {pattern:t.pattern,outcome:ms<2500?'fast_reject':'timeout',ms};
  }
}
document.getElementById('start').onclick=async()=>{
  document.getElementById('start').disabled=true;
  log('در حال تست…');
  const batch=await (await fetch('/api/test-batch')).json();
  if(batch.exit){ document.getElementById('exit').textContent=
    'خروجی اینترنت تو: '+(batch.exit.country||'?')+' — '+(batch.exit.org||batch.exit.asn||'');
    if(batch.exit.country && batch.exit.country!=='IR'){
      log('⚠️ خروجی تو ایران نیست (VPN روشنه؟)؛ نتیجه ثبت نمی‌شه. VPN رو خاموش کن و دوباره تست بگیر.');
      document.getElementById('start').disabled=false; return; } }
  const reports=[];
  for(const t of batch.targets){ const r=await probe(t); reports.push(r);
    log(t.name+': '+(r.outcome==='ok'?'✅ '+r.ms+'ms':'❌')); }
  await fetch('/api/test-report',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({reports})});
  log('تموم شد، ممنون! نتیجه ثبت شد.');
};
</script></body></html>`;
}

const CORS = { "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type" };
async function handleTestBatch(request, env) {
  const exit = { country: request.cf?.country || "",
    asn: request.cf?.asn ? String(request.cf.asn) : "",
    org: request.cf?.asOrganization || "" };
  try {
    const payload = await fetchLatestTop10(env);
    return Response.json({ targets: extractTestTargets(payload), exit },
      { headers: CORS });
  } catch { return Response.json({ targets: [], exit }, { headers: CORS }); }
}

async function handleTestReport(request, env) {
  let body;
  try { body = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
  const reports = Array.isArray(body?.reports) ? body.reports.slice(0, 25) : [];
  const asn = request.cf?.asn ? String(request.cf.asn) : "unknown";
  const country = request.cf?.country || "";
  if (country && country !== "IR") {
    return Response.json({ ok: true, recorded: 0, note: "non-ir", country }, { headers: CORS });
  }
  const stub = proxyStoreStub(env);
  if (!stub) return Response.json({ ok: false }, { status: 503 });
  const res = await stub.fetch("https://proxy-store/browser-report", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ reports, asn }),
  });
  return res;
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(handleScheduled(env).catch(() => {}));
  },
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/status.json") {
      return Response.json(publicStatus(await getStoreStatus(env)));
    }
    if (request.method === "GET" && url.pathname === "/test") {
      return new Response(testPageHtml(), {
        headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (request.method === "GET" && url.pathname === "/api/test-batch") {
      return handleTestBatch(request, env);
    }
    if (request.method === "OPTIONS" && url.pathname.startsWith("/api/test-")) {
      return new Response(null, { headers: CORS });
    }
    if (request.method === "POST" && url.pathname === "/api/test-report") {
      return handleTestReport(request, env);
    }
    if (request.method === "GET") {
      return new Response("Iran config scanner webhook is running.", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }
    const expectedSecret = env.TELEGRAM_WEBHOOK_SECRET || "";
    if (expectedSecret) {
      const actual = request.headers.get("x-telegram-bot-api-secret-token") || "";
      if (actual !== expectedSecret) {
        return new Response("Forbidden", { status: 403 });
      }
    }
    let update;
    try {
      update = await request.json();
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
