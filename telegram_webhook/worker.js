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
const PROXY_CHANNELS = ["lazzzyturtle", "iMTProto", "proxy_teIegram", "iRoProxy"];
const PROXY_CANDIDATE_LIMIT = 40;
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

export function replyKeyboard() {
  // Persistent keyboard at the bottom of the chat. Pressing it sends
  // BUTTON_TEXT as a normal message.
  return {
    keyboard: [[{ text: BUTTON_TEXT }, { text: PROXY_BUTTON_TEXT }]],
    resize_keyboard: true,
    is_persistent: true,
  };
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

export function githubContentsUrl(env) {
  const owner = encodeURIComponent(env.GITHUB_OWNER || "");
  const repo = encodeURIComponent(env.GITHUB_REPO || "");
  const path = String(env.TOP10_PATH || "latest_top10.json")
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
  const out = [];
  const seen = new Set();
  let round = 0;
  while (out.length < limit) {
    let added = false;
    for (const list of byChannel) {
      const item = list[round];
      if (!item) continue;
      const key = `${item.server.toLowerCase()}:${item.port}:${item.secret.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key); out.push(item); added = true;
      if (out.length >= limit) break;
    }
    if (!added) break;
    round += 1;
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
    ? { country: "IR", tags: ["eyeball-network"], limit: 3 }
    : { country: "IR", limit: 3 };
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

export async function testProxiesFromIran(candidates, fetchImpl = fetch) {
  const deadline = Date.now() + 45000;
  let rateLimited = false;
  const tested = [];
  // Batches of 5 creations, paced; only server/port/SNI are sent.
  const passCount = () => tested.filter((p) => p.tcp && p.tcp.ok >= 2 && p.tcp.ok * 2 >= p.tcp.tested).length;
  for (let i = 0; i < candidates.length && !rateLimited; i += 5) {
    if (passCount() >= 14) break; // enough confirmed; spare probe budget
    const batch = candidates.slice(i, i + 5);
    const outcomes = await Promise.all(batch.map(async (proxy, j) => {
      await sleep(j * 300);
      try {
        const tcp = await globalpingMeasurement(fetchImpl, globalpingBody(proxy), deadline);
        return { ...proxy, tcp, iranScope: tcp ? "eyeball" : null };
      } catch (e) {
        if (e.rateLimited) rateLimited = true;
        return { ...proxy, tcp: null };
      }
    }));
    tested.push(...outcomes);
  }
  // Probe-unavailable (tcp null) is not "filtered": retry those once
  // with any Iran probe (datacenter included) and label the scope.
  if (!rateLimited && passCount() < 10) {
    const unknown = tested.filter((p) => !p.tcp).slice(0, 10);
    for (let i = 0; i < unknown.length && !rateLimited; i += 5) {
      await Promise.all(unknown.slice(i, i + 5).map(async (proxy, j) => {
        await sleep(j * 300);
        try {
          proxy.tcp = await globalpingMeasurement(fetchImpl, globalpingBody(proxy, false, false), deadline);
          if (proxy.tcp) proxy.iranScope = "any";
        } catch (e) { if (e.rateLimited) rateLimited = true; }
      }));
    }
  }
  const passing = tested.filter((p) => p.tcp && p.tcp.ok >= 2 && p.tcp.ok * 2 >= p.tcp.tested);
  // Fake-TLS (ee) proxies: extra TLS/SNI handshake evidence, top 10.
  const tlsTargets = passing.filter((p) => p.sni).slice(0, 10);
  for (let i = 0; i < tlsTargets.length && !rateLimited; i += 5) {
    await Promise.all(tlsTargets.slice(i, i + 5).map(async (proxy, j) => {
      await sleep(j * 300);
      try { proxy.tls = await globalpingMeasurement(fetchImpl, globalpingBody(proxy, true), deadline); }
      catch (e) { if (e.rateLimited) rateLimited = true; proxy.tls = null; }
    }));
  }
  for (const p of passing) {
    p.score = (p.tcp.ok / p.tcp.tested) * 100
      + (p.tls?.tested ? (p.tls.ok / p.tls.tested) * 40 : 0)
      - Math.min(30, (p.tcp.latency ?? 300) / 20);
  }
  passing.sort((a, b) => b.score - a.score);
  // Balanced: best of each channel first, then fill by score.
  const selected = [];
  for (const channel of PROXY_CHANNELS) {
    const best = passing.find((p) => p.channel === channel && !selected.includes(p));
    if (best) selected.push(best);
  }
  for (const p of passing) {
    if (selected.length >= 10) break;
    if (!selected.includes(p)) selected.push(p);
  }
  selected.sort((a, b) => b.score - a.score);
  return { selected: selected.slice(0, 10), tested: tested.length, passing: passing.length, rateLimited,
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
    const latency = p.tcp?.latency != null ? ` — ${Math.round(p.tcp.latency)}ms` : "";
    const tls = p.tls?.tested ? ` — TLS ${p.tls.ok}/${p.tls.tested}` : "";
    messages.push(`<b>${i + 1}.</b> 🇮🇷✅ ${p.tcp.ok}/${p.tcp.tested} ${p.iranScope === "any" ? "پروب ایران" : "پروب خانگی ایران"}${latency}${tls} — @${escapeHtml(p.channel)}\n<a href="${escapeHtml(p.link)}">اتصال پروکسی ${i + 1}</a>`);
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
      tcp: p.tcp, tls: p.tls || null, score: p.score,
    })),
    tested: result.tested, passing: result.passing,
    rateLimited: result.rateLimited, unavailable: result.unavailable || 0,
  };
}

// Durable Object holding the latest precomputed proxy list.
export class ProxyStore {
  constructor(state) { this.state = state; }
  async fetch(request) {
    if (request.method === "PUT") {
      const payload = await request.json();
      await this.state.storage.put("latest", payload);
      return Response.json({ ok: true, count: payload.items?.length || 0 });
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

export async function handleScheduled(env, fetchImpl = fetch) {
  const payload = await refreshProxies(fetchImpl);
  // Keep the previous list if this run found nothing confirmed.
  const stored = await storeProxies(env, payload);
  return { ok: true, count: payload.items.length, stored };
}

async function sendProxyPayload(env, chatId, payload, fetchImpl) {
  for (const text of formatProxyMessages(payload)) {
    await telegram(env, "sendMessage", {
      chat_id: chatId, text, parse_mode: "HTML",
      disable_web_page_preview: true, reply_markup: replyKeyboard(),
    }, fetchImpl);
  }
  return { ok: true, action: "proxy", count: payload.items?.length || 0 };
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
      reply_markup: replyKeyboard(),
    }, fetchImpl);
    const payload = await refreshProxies(fetchImpl);
    await storeProxies(env, payload).catch(() => false);
    return await sendProxyPayload(env, chatId, payload, fetchImpl);
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم پروکسی‌ها رو بگیرم یا تست کنم. چند دقیقه دیگه دوباره امتحان کن.",
      reply_markup: replyKeyboard(),
    }, fetchImpl);
    return { ok: false, action: "proxy_error" };
  }
}

async function fetchLatestTop10(env, fetchImpl = fetch) {
  if (!env.GITHUB_OWNER || !env.GITHUB_REPO || !env.GITHUB_TOKEN) {
    throw new Error("GitHub webhook settings are incomplete");
  }
  const response = await fetchImpl(githubContentsUrl(env), {
    headers: {
      accept: "application/vnd.github.raw+json",
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      "x-github-api-version": "2022-11-28",
      "user-agent": "iran-config-scanner-webhook",
    },
  });
  if (!response.ok) {
    throw new Error(`GitHub latest_top10 fetch failed (${response.status})`);
  }
  return response.json();
}

async function sendLatestTop10(env, chatId, fetchImpl) {
  try {
    const payload = await fetchLatestTop10(env, fetchImpl);
    for (const text of formatTop10Messages(payload)) {
      await telegram(env, "sendMessage", {
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        disable_web_page_preview: true,
        // Re-attach on every response so the bottom button stays.
        reply_markup: replyKeyboard(),
      }, fetchImpl);
    }
    return { ok: true, action: "top10", count: payload.items?.length || 0 };
  } catch (_error) {
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "فعلاً نتونستم آخرین لیست رو از گیت‌هاب بخونم. بعد از اسکن بعدی دوباره امتحان کن.",
      reply_markup: replyKeyboard(),
    }, fetchImpl);
    return { ok: false, action: "top10_error" };
  }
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
      reply_markup: replyKeyboard(),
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

  if (message?.text?.trim() === PROXY_BUTTON_TEXT ||
      /^\/proxy(?:@\w+)?(?:\s|$)/.test(message?.text || "")) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    return sendProxies(env, chatId, fetchImpl, ctx);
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

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(handleScheduled(env).catch(() => {}));
  },
  async fetch(request, env, ctx) {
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
