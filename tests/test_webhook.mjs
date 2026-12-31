import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  extractProxyLinks,
  balancedProxyCandidates,
  fakeTlsSni,
  formatProxyMessages,
  formatTop10Messages,
  githubContentsUrl,
  handleUpdate,
  inlineKeyboard,
  replyKeyboard,
  extractTestTargets,
  parseConfigHostPort,
  catalogAllItems,
  catalogEntryItems,
  handleScheduled,
  proxyAgeText,
  isAllowed,
  balancedProxyCandidates as weightedCandidates,
  proxyMajority,
  parseFeedbackCallback,
  feedbackKeyboard,
  countryKeyboard,
  formatCountryMessages,
  formatStatusMessage,
  publicStatus,
  ProxyStore,
  formatTop50Messages,
  formatMyTop50Messages,
  myTop50ChunkKeyboard,
  parseSingleCallback,
  sortTop50Items,
  validateTelegramInitData,
  hashUserId,
  fetchSpeedPool,
  handleTestReport,
  testPageHtml,
  configType,
  typeKeyboard,
  formatTypeMessages,
  subscriptionBody,
  subscriptionLines,
  subscriptionLineCount,
  subscriptionCountsByType,
  subscriptionResponse,
  sanitizeConfigForSub,
  filterSubscriptionItems,
  handleSubscription,
  subUrl,
  extractCatalogTestTargets,
  configPattern,
  patternRank,
  resolveCatalogRef,
  personalSubToken,
  handleTestBatch,
  testSessionToken,
  verifyTestSessionToken,
  fetchCatalog,
  chunkGroups,
  itemId,
  verifyPersonalSubToken,
  validTestHost,
  setupBotMenu,
  BOT_COMMANDS,
  testPageUrlForUser,
  storeProxies,
  mergeProxyPayloads,
  testProxiesFromIran,
  validProxySecret,
  PROXY_CHANNELS,
  PROXY_LIST_SOURCES,
  formatAllSubMessage,
  formatAllSubMessages,
  applySubIndex,
  verifyPersonalSubTokenFull,
  PROXY_BUDGET_UNAUTH,
  classifyProbeSample,
  scoreProbeSamples,
  scoreProbeSummary,
  storedScore,
  isBrowserTestable,
  sanitizeProxyAttempt,
  countryAvailable,
  sortCatalogItems,
  formatConfigEntry,
  qualityBand,
  recommendationTier,
  effectiveSpeed,
  speedIsCapped,
  MAX_REPORTED_MBPS,
  isVerifiedPersonal,
  scannerVerified,
  myTop50Layout,
  isAdmin,
  formatUsersMessages,
  publicStatus as publicStatus2,
} from "../telegram_webhook/worker.js";
import { createHmac } from "node:crypto";

assert.equal(inlineKeyboard().inline_keyboard[0][0].callback_data, "top10");
assert.deepEqual(replyKeyboard(), {
  keyboard: [[{ text: "تست از اینترنت من" }],
             [{ text: "ساب همه کانفیگ‌ها" }, { text: "پروکسی" }],
             [{ text: "۵۰ تای برتر اینترنت من" }, { text: "کشورها" }],
             [{ text: "نوع کانفیگ" }, { text: "⬇️ بستن دکمه‌ها" }]],
  resize_keyboard: true,
  // Not persistent: Telegram's own toggle can collapse it, and the
  // hide button / /hide removes it (see hide tests below).
  is_persistent: false,
  input_field_placeholder: "یه دکمه رو انتخاب کن…",
});
// Every menu entry carries an icon; empty states name the next step.
assert.ok(BOT_COMMANDS.every((c) => /^\p{Extended_Pictographic}/u.test(c.description)));
assert.match(formatMyTop50Messages([])[0], /📭.*تست از اینترنت من/s);
assert.match(formatTop50Messages({ items: [] })[0], /📭.*۵۰ کانفیگ/s);
assert.equal(isAllowed({ ALLOWED_CHAT_IDS: "123" }, 123, 999), true);
assert.equal(isAllowed({ ALLOWED_CHAT_IDS: "123" }, 999, 999), false);
// Empty/unset allowlists = owner + friends/everyone can use button.
assert.equal(isAllowed({}, 999, 888), true);
assert.equal(isAllowed(
  { ALLOWED_CHAT_IDS: "", ALLOWED_USER_IDS: "  " }, 999, 888), true);
assert.equal(isAllowed(
  { ALLOWED_USER_IDS: "456,789" }, 999, 789), true);
assert.equal(isAllowed(
  { ALLOWED_USER_IDS: "456,789" }, 999, 111), false);
assert.match(
  githubContentsUrl({ GITHUB_OWNER: "o", GITHUB_REPO: "r" }),
  /repos\/o\/r\/contents\/latest_top10\.json\?ref=main$/,
);

const payload = {
  generated_at: "2026-12-25T00:00:00+00:00",
  items: [{
    rank: 1,
    name: "🇩🇪 آلمان 1",
    display_name: "🇩🇪 آلمان 1",
    original_name: "Fast <Iran>",
    config: "vless://example#%F0%9F%87%A9%F0%9F%87%AA",
    iran_status: "iran_home_ok",
    latency_ms: 123,
    speed_mbps: 25.5,
  }],
};
const messages = formatTop10Messages(payload);
assert.match(messages.join("\n"), /🇩🇪 آلمان 1/);
assert.doesNotMatch(messages.join("\n"), /Fast/);
assert.match(messages.join("\n"), /25\.50 Mbps/);
assert.match(messages.join("\n"), /vless:\/\/example/);

const calls = [];
async function fakeFetch(url, options = {}) {
  calls.push({ url: String(url), options });
  if (String(url).includes("api.github.com")) {
    return {
      ok: true,
      status: 200,
      json: async () => payload,
    };
  }
  return {
    ok: true,
    status: 200,
    json: async () => ({ ok: true }),
  };
}

const env = {
  TELEGRAM_BOT_TOKEN: "test-token",
  TELEGRAM_WEBHOOK_SECRET: "test-webhook-secret",
  GITHUB_TOKEN: "github-test-token",
  GITHUB_OWNER: "owner",
  GITHUB_REPO: "repo",
  ALLOWED_CHAT_IDS: "123",
  ALLOWED_USER_IDS: "456",
};
const result = await handleUpdate({
  callback_query: {
    id: "callback-1",
    data: "top10",
    from: { id: 456 },
    message: { chat: { id: 123 } },
  },
}, env, fakeFetch);
assert.equal(result.ok, true);
assert.equal(result.action, "all_sub");
assert.ok(calls.some((call) => call.url.includes("answerCallbackQuery")));
assert.ok(calls.some((call) => call.url.includes("api.github.com")));
assert.ok(calls.some((call) => {
  if (!call.url.includes("sendMessage")) return false;
  const body = JSON.parse(call.options.body);
  return body.reply_markup?.keyboard?.[0]?.[0]?.text ===
      "تست از اینترنت من" &&
    body.reply_markup?.keyboard?.[1]?.[0]?.text ===
      "ساب همه کانفیگ‌ها" &&
    body.reply_markup?.resize_keyboard === true &&
    body.reply_markup?.is_persistent === false &&
    body.reply_markup?.keyboard?.flat()
      .some((b) => b.text === "⬇️ بستن دکمه‌ها");
}));

// /start sends short text + bottom keyboard, without fetching configs.
calls.length = 0;
const startResult = await handleUpdate({
  message: {
    text: "/start",
    chat: { id: 123 },
    from: { id: 456 },
  },
}, env, fakeFetch);
assert.equal(startResult.action, "start");
// /start registers chat menu commands + menu button, then sends keyboard.
assert.ok(calls.some((c) => c.url.includes("setMyCommands")));
assert.ok(calls.some((c) => c.url.includes("setChatMenuButton")));
{
  const cmdCall = calls.find((c) => c.url.includes("setMyCommands"));
  const cmds = JSON.parse(cmdCall.options.body).commands
    .map((c) => c.command);
  assert.deepEqual(cmds, ["test", "mine", "configs", "revokesub",
    "countries", "types", "proxy", "status", "hide", "help", "start"]);
  const menuCall = calls.find((c) => c.url.includes("setChatMenuButton"));
  assert.equal(JSON.parse(menuCall.options.body).menu_button.type,
    "commands");
  const sendCall = calls.find((c) => c.url.includes("sendMessage"));
  const body = JSON.parse(sendCall.options.body);
  assert.match(body.text, /دکمه‌های پایین صفحه/);
  const kbTest = body.reply_markup.keyboard.flat()
    .find((b) => b.text === "تست از اینترنت من");
  assert.match(kbTest.web_app.url,
    /\/test\?t=[0-9a-f]{64}\.\d+\.[0-9a-f]{64}$/);
  // /start restores the (collapsible) keyboard incl. the hide button.
  assert.equal(body.reply_markup.is_persistent, false);
  assert.ok(body.reply_markup.keyboard.flat()
    .some((b) => b.text === "⬇️ بستن دکمه‌ها"));
  assert.match(body.text, /\/hide/);
}

// Hide button and /hide remove the keyboard; /start brings it back.
for (const hideText of ["⬇️ بستن دکمه‌ها", "/hide"]) {
  calls.length = 0;
  const hideResult = await handleUpdate({
    message: { text: hideText, chat: { id: 123 }, from: { id: 456 } },
  }, env, fakeFetch);
  assert.equal(hideResult.action, "hide");
  const sends = calls.filter((c) => c.url.includes("sendMessage"));
  assert.equal(sends.length, 1);
  const body = JSON.parse(sends[0].options.body);
  assert.deepEqual(body.reply_markup, { remove_keyboard: true });
  assert.match(body.text, /\/start/);
  assert.ok(!calls.some((c) => c.url.includes("api.github.com")));
}
// Disallowed chat cannot hide (no message sent at all).
calls.length = 0;
const hideDenied = await handleUpdate({
  message: { text: "/hide", chat: { id: 999 }, from: { id: 999 } },
}, env, fakeFetch);
assert.equal(hideDenied.ignored, true);
assert.equal(calls.length, 0);

// Pressing bottom button sends its exact text; worker returns stored list.
calls.length = 0;
const buttonResult = await handleUpdate({
  message: {
    text: "دریافت ۱۰ کانفیگ برتر",
    chat: { id: 123 },
    from: { id: 456 },
  },
}, env, fakeFetch);
assert.equal(buttonResult.ok, true);
assert.equal(buttonResult.action, "all_sub");
assert.ok(calls.some((call) => {
  if (!call.url.includes("sendMessage")) return false;
  const body = JSON.parse(call.options.body);
  return body.text.includes("subs/all");
}));

console.log("webhook tests passed");

// Friend access with empty allowlists: /start + bottom button work.
calls.length = 0;
const friendEnv = { ...env, ALLOWED_CHAT_IDS: "", ALLOWED_USER_IDS: "" };
const friendStart = await handleUpdate({
  message: { text: "/start", chat: { id: 999 }, from: { id: 888 } },
}, friendEnv, fakeFetch);
assert.equal(friendStart.action, "start");
const friendButton = await handleUpdate({
  message: {
    text: "دریافت ۱۰ کانفیگ برتر",
    chat: { id: 999 }, from: { id: 888 },
  },
}, friendEnv, fakeFetch);
assert.equal(friendButton.action, "all_sub");

// Fallback payload is clearly marked in the button response.
assert.match(
  formatTop10Messages({ ...payload, selection_mode: "fallback_unknown" })
    .join("\n"),
  /گزینه‌های جایگزین با وضعیت نامشخص/,
);


// --- MTProto proxy button ---
{
  const eeSecret = "ee" + "11".repeat(16) +
    Buffer.from("example.com").toString("hex");
  assert.equal(fakeTlsSni(eeSecret), "example.com");
  const html = `
    <a href="https://t.me/proxy?server=old.example&amp;port=443&amp;secret=${eeSecret}">old</a>
    <a href="tg://proxy?server=new.example&port=8443&secret=dd${"22".repeat(16)}">new</a>
    <a href="https://t.me/proxy?server=new.example&port=8443&secret=dd${"22".repeat(16)}">dup</a>`;
  const links = extractProxyLinks(html, "iRoProxy");
  assert.equal(links.length, 2);
  // Real t.me/s pages double-encode hrefs (&amp;amp;port=...).
  const doubleEncoded = extractProxyLinks(
    `<a href="https://t.me/proxy?server=d.example&amp;amp;port=8880&amp;amp;secret=${eeSecret}">d</a>`,
    "lazzzyturtle");
  assert.equal(doubleEncoded.length, 1);
  assert.equal(doubleEncoded[0].port, 8880);
  assert.equal(links[0].server, "new.example"); // newest first
  assert.equal(links[1].sni, "example.com");
  const balanced = balancedProxyCandidates(
    [[links[0], links[1]], [{ ...links[0], server: "b.example", secret: "aa" }]], 3);
  assert.equal(balanced[1].server, "b.example");
  assert.match(formatProxyMessages({ selected: [{
    channel: "iRoProxy", link: links[0].link,
    tcp: { ok: 3, tested: 3, latency: 90 }, tls: null,
  }] }).join("\n"), /پروکسی ۱/);
}

// Proxy button end-to-end with fake channel pages + Globalping.
{
  const proxyCalls = [];
  async function proxyFetch(url, options = {}) {
    const u = String(url);
    proxyCalls.push({ url: u, options });
    if (u.startsWith("https://t.me/s/")) {
      const channel = u.split("/").pop();
      const html = [1, 2, 3].map((n) =>
        `<a href="https://t.me/proxy?server=${channel}${n}.example&port=443&secret=dd${"33".repeat(16)}">p</a>`
      ).join("");
      return { ok: true, status: 200, text: async () => html,
               json: async () => ({}) };
    }
    if (u.includes("api.globalping.io") && options.method === "POST") {
      // Secret must never be sent to the probe API.
      assert.doesNotMatch(options.body, /secret|3333/);
      return { ok: true, status: 201,
               json: async () => ({ id: "m1", probesCount: 3 }) };
    }
    if (u.includes("api.globalping.io")) {
      return { ok: true, status: 200, json: async () => ({
        status: "finished",
        results: [0, 1, 2].map(() => ({ result: {
          status: "finished", stats: { rcv: 2 },
          timings: [{ rtt: 80 }],
        } })),
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const proxyResult = await handleUpdate({
    message: { text: "پروکسی", chat: { id: 123 }, from: { id: 456 } },
  }, env, proxyFetch);
  assert.equal(proxyResult.action, "proxy");
  assert.ok(proxyResult.count > 10 && proxyResult.count <= 100);
  assert.ok(proxyCalls.some((c) => c.url.includes("t.me/s/iRoProxy")));
  assert.ok(proxyCalls.some((c) => c.url.includes("api.globalping.io")));
}
console.log("proxy webhook tests passed");

// --- Precomputed proxies: stored list served instantly ---
{
  assert.match(proxyAgeText(new Date(Date.now() - 2 * 3600e3).toISOString()), /2 ساعت/);
  let storedPayload = {
    generated_at: new Date().toISOString(),
    items: [{ channel: "iRoProxy", link: "https://t.me/proxy?server=x.example&port=443&secret=aa",
              iranScope: "eyeball", tcp: { ok: 3, tested: 3, latency: 70 }, tls: null }],
  };
  const fakeStore = {
    idFromName: () => "id",
    get: () => ({
      fetch: async (url, options = {}) => {
        if (options.method === "PUT") {
          storedPayload = JSON.parse(options.body);
          return { ok: true, json: async () => ({ ok: true }) };
        }
        return { ok: true, json: async () => storedPayload };
      },
    }),
  };
  const storeEnv = { ...env, PROXY_STORE: fakeStore };
  const instantCalls = [];
  async function instantFetch(url, options = {}) {
    instantCalls.push(String(url));
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const instant = await handleUpdate({
    message: { text: "پروکسی", chat: { id: 123 }, from: { id: 456 } },
  }, storeEnv, instantFetch);
  assert.equal(instant.action, "proxy");
  assert.equal(instant.count, 1);
  // No channel fetch / probe test on button press.
  assert.ok(!instantCalls.some((u) => u.includes("t.me/s/") || u.includes("globalping")));

  // Scheduled refresh fetches channels, tests, and stores.
  async function schedFetch(url, options = {}) {
    const u = String(url);
    if (u.startsWith("https://t.me/s/")) {
      const channel = u.split("/").pop();
      const html = [1, 2, 3].map((n) =>
        `<a href="https://t.me/proxy?server=${channel}${n}.example&port=443&secret=${"44".repeat(16)}">p</a>`
      ).join("");
      return { ok: true, status: 200, text: async () => html, json: async () => ({}) };
    }
    if (u.includes("api.globalping.io") && options.method === "POST") {
      return { ok: true, status: 201, json: async () => ({ id: "m2", probesCount: 3 }) };
    }
    if (u.includes("api.globalping.io")) {
      return { ok: true, status: 200, json: async () => ({
        status: "finished",
        results: [0, 1, 2].map(() => ({ result: {
          status: "finished", stats: { rcv: 2 }, timings: [{ rtt: 60 }],
        } })),
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const sched = await handleScheduled(storeEnv, schedFetch,
    { pollMs: 0, staggerMs: 0 });
  assert.ok(sched.count > 10 && sched.count <= 100);
  assert.equal(sched.stored, true);
  assert.equal(storedPayload.items.length, sched.count);

  // A thinner fresh refresh must not overwrite the fuller recent
  // stored list (2026-12-26: 2 proxies replaced a stored 10).
  async function thinFetch(url, options = {}) {
    const u = String(url);
    if (u.startsWith("https://t.me/s/")) {
      const channel = u.split("/").pop();
      const html = channel === "lazzzyturtle"
        ? [1, 2].map((n) =>
            `<a href="https://t.me/proxy?server=thin${n}.example&port=443&secret=${"55".repeat(16)}">p</a>`
          ).join("")
        : "";
      return { ok: true, status: 200, text: async () => html, json: async () => ({}) };
    }
    if (u.includes("api.globalping.io") && options.method === "POST") {
      return { ok: true, status: 201, json: async () => ({ id: "m3", probesCount: 3 }) };
    }
    if (u.includes("api.globalping.io")) {
      return { ok: true, status: 200, json: async () => ({
        status: "finished",
        results: [0, 1, 2].map(() => ({ result: {
          status: "finished", stats: { rcv: 2 }, timings: [{ rtt: 60 }],
        } })),
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const thin = await handleScheduled(storeEnv, thinFetch,
    { pollMs: 0, staggerMs: 0 });
  assert.ok(thin.count >= sched.count && thin.count <= 100);
  assert.equal(storedPayload.items.length, thin.count);

  // Subrequest budget (2026-12-31 root cause): free-plan Workers
  // allow 50 external subrequests/invocation. A refresh must fit
  // channel pages + list + Globalping POSTs/polls inside our
  // 44 cap: one page per channel, one rotating list source, and
  // probing stops cleanly at the cap instead of every later
  // measurement dying as diagnostics "network".
  const subCalls = [];
  async function subFetch(url, options = {}) {
    const u = String(url);
    subCalls.push(u);
    if (u.startsWith("https://t.me/s/")) {
      const channel = u.split("/").pop().split("?")[0];
      const html = Array.from({ length: 20 }, (_, n) =>
        `<a href="https://t.me/proxy?server=${channel}${n}.example&port=443&secret=${"66".repeat(16)}">p</a>`
      ).join("") + `<div data-post="${channel}/100"></div>`;
      return { ok: true, status: 200, text: async () => html,
               json: async () => ({}) };
    }
    if (u.includes("api.globalping.io") && options.method === "POST") {
      return { ok: true, status: 201,
               json: async () => ({ id: "m9", probesCount: 2 }) };
    }
    if (u.includes("api.globalping.io")) {
      return { ok: true, status: 200, json: async () => ({
        status: "finished",
        results: [0, 1].map(() => ({ result: {
          status: "finished", stats: { rcv: 2 },
          timings: [{ rtt: 50 }] } })),
      }) };
    }
    // Rotating proxy list source.
    return { ok: true, status: 200,
             text: async () => "https://t.me/proxy?server=list1.example&port=443&secret="
               + "77".repeat(16),
             json: async () => ({}) };
  }
  const sub = await handleScheduled(storeEnv, subFetch,
    { pollMs: 0, staggerMs: 0, force: true });
  assert.ok(subCalls.length <= 44,
    `refresh used ${subCalls.length} external fetches, cap is 44`);
  assert.equal(
    subCalls.filter((u) => u.startsWith("https://t.me/s/")).length,
    PROXY_CHANNELS.length); // one page per channel, no pagination
  assert.ok(sub.count > 10, `expected >10 proxies, got ${sub.count}`);
  assert.ok(storedPayload.diagnostics.subrequests <= 44);
  assert.equal(storedPayload.diagnostics.network, undefined);
}
console.log("precomputed proxy tests passed");

// --- Weighted proxies, majority, feedback, status, countries ---
{
  const mk = (channel, n) => Array.from({length: n}, (_, i) => ({
    channel, server: `${channel}${i}.example`, port: 443,
    secret: `s${channel}${i}`, link: "https://t.me/proxy?x=1",
  }));
  const cand = weightedCandidates(
    [mk("lazzzyturtle", 10), mk("iMTProto", 10), mk("iRoProxy", 10)], 15);
  const lazz = cand.filter((c) => c.channel === "lazzzyturtle").length;
  assert.ok(lazz >= 7, `lazzzyturtle weighted, got ${lazz}/15`);
  assert.ok(cand.some((c) => c.channel === "iMTProto"));
  assert.equal(proxyMajority({ ok: 3, tested: 5 }), true);
  assert.equal(proxyMajority({ ok: 2, tested: 5 }), false);
  assert.equal(proxyMajority({ ok: 2, tested: 3 }), true);
  assert.equal(proxyMajority({ ok: 2, tested: 2 }), true);
  assert.equal(proxyMajority({ ok: 2, tested: 4 }), false);
  assert.equal(proxyMajority({ ok: 1, tested: 1 }), false);
  assert.equal(proxyMajority({ ok: 5, tested: 5 }), true);
  assert.deepEqual(parseFeedbackCallback("fb:config:plain_domain_sni:ok"),
    { listType: "config", pattern: "plain_domain_sni", verdict: "ok" });
  assert.equal(parseFeedbackCallback("fb:config:evil:ok"), null);
  assert.equal(feedbackKeyboard("proxy", "lazzzyturtle")
    .inline_keyboard[0][1].callback_data, "fb:proxy:lazzzyturtle:bad");

  const byCountry = {
    generated_at: "2026-12-26T00:00:00+00:00",
    counts: { DE: 2, US: 0 },
    countries: {
      DE: { code: "DE", name_fa: "آلمان", flag: "🇩🇪", count: 2, items: [
        { rank: 1, display_name: "🇩🇪 آلمان 1", iran_status: "iran_home_ok",
          latency_ms: 90, speed_mbps: 20, config: "vless://de1",
          pattern: "plain_domain_sni" },
        { rank: 2, display_name: "🇩🇪 آلمان 2", iran_status: "iran_home_ok",
          latency_ms: 95, speed_mbps: 18, config: "vless://de2",
          pattern: "plain_ip_no_sni" },
      ]},
      US: { code: "US", name_fa: "آمریکا", flag: "🇺🇸", count: 0, items: [] },
    },
  };
  const kb = countryKeyboard(byCountry);
  const flat = kb.inline_keyboard.flat();
  assert.equal(flat.length, 1);
  assert.match(flat.find((b) => b.callback_data === "country:DE:0").text, /\(2\)/);
  assert.match(formatCountryMessages(byCountry, "DE").join("\n"), /vless:\/\/de1/);
  assert.match(formatCountryMessages(byCountry, "US").join("\n"), /فعلاً/);
  assert.match(formatStatusMessage(
    { generated_at: "t", items: [1, 2] },
    { proxy_count: 7, proxy_generated_at: new Date().toISOString(),
      feedback: { "config:plain_domain_sni": { ok: 3, bad: 1 },
                  "proxy:lazzzyturtle": { ok: 5, bad: 2 } } }),
    /بازخورد کانفیگ: ✅ 3 \/ ❌ 1/);

  // Durable Object aggregate feedback (no IDs stored).
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v),
  }});
  let res = await store.fetch(new Request("https://x/feedback", {
    method: "POST", body: JSON.stringify(
      { listType: "config", pattern: "plain_ip_no_sni", verdict: "ok" }),
  }));
  assert.equal(res.ok, true);
  res = await store.fetch(new Request("https://x/status"));
  const status = await res.json();
  assert.equal(status.feedback["config:plain_ip_no_sni"].ok, 1);

  // Countries button + country tap + feedback + /status end-to-end.
  const calls2 = [];
  const storeEnv2 = { ...env, ALLOWED_CHAT_IDS: "", ALLOWED_USER_IDS: "",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(
        new Request(url, options)),
    }) } };
  async function fetch2(url, options = {}) {
    const u = String(url); calls2.push({ url: u, options });
    if (u.includes("latest_by_country.json")) {
      return { ok: true, status: 200, json: async () => byCountry };
    }
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => payload };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const countriesResult = await handleUpdate({
    message: { text: "کشورها", chat: { id: 999 }, from: { id: 888 } },
  }, storeEnv2, fetch2);
  assert.equal(countriesResult.action, "countries");
  const countryResult = await handleUpdate({
    callback_query: { id: "c1", data: "country:DE",
      from: { id: 888 }, message: { chat: { id: 999 } } },
  }, storeEnv2, fetch2);
  assert.equal(countryResult.action, "country");
  assert.equal(countryResult.count, 2);
  const fbResult = await handleUpdate({
    callback_query: { id: "f1", data: "fb:proxy:lazzzyturtle:bad",
      from: { id: 888 }, message: { chat: { id: 999 } } },
  }, storeEnv2, fetch2);
  assert.equal(fbResult.action, "feedback");
  const statusResult = await handleUpdate({
    message: { text: "/status", chat: { id: 999 }, from: { id: 888 } },
  }, storeEnv2, fetch2);
  assert.equal(statusResult.action, "status");
  // Public aggregate status: pattern totals only, ASN stripped.
  const pub = publicStatus({ proxy_count: 10,
    proxy_generated_at: "2026-12-26T12:00:00Z",
    feedback: { "config:ss": { ok: 1, bad: 2 } },
    browser_agg: { "ss|12345": { n: 3, ok: 1, ms_total: 10 },
                   "ss|678": { n: 2, ok: 2, ms_total: 5 } } });
  assert.equal(pub.proxy_count, 10);
  assert.deepEqual(pub.browser_by_pattern.ss, { n: 5, ok: 3 });
  assert.equal(JSON.stringify(pub).includes("12345"), false);
  // Count-shaped DO fields are rebuilt, never passed through raw:
  // a poisoned stored payload cannot republish hosts/secrets.
  const poisoned = publicStatus({
    proxy_diagnostics: { no_probes: 2, "evil.example.com": "secret-x" },
    proxy_channels: { lazzzyturtle: 3, "evil.example.com": 9 },
    proxy_channel_fetch: { lazzzyturtle: { count: 5, pages_ok: 2,
      note: "secret-x" } },
    feedback: { "config:ss": { ok: 1, bad: 0, note: "secret-x" },
      "config:evil.example.com": { ok: 9, bad: 9 } },
    browser_agg: { "evil.example.com|1": { n: 9, ok: 9 } } });
  assert.equal(JSON.stringify(poisoned).includes("secret-x"), false);
  assert.equal(JSON.stringify(poisoned).includes("evil"), false);
  assert.deepEqual(poisoned.proxy_diagnostics, { no_probes: 2 });
  assert.deepEqual(poisoned.feedback, { "config:ss": { ok: 1, bad: 0 } });
}
console.log("countries/feedback/status tests passed");

// Browser community-test targets: id/host/port/pattern/name/speed
// only, no credentials or config links; whole pool up to 500.
{
  const targets = extractTestTargets({ items: [
    { id: "abc123", config: "vless://uuid-secret@example.com:9443?security=tls#x",
      pattern: "plain_domain_sni", display_name: "فنلاند 1", speed_mbps: 42.5 },
    { config: "vless://uuid@192.168.1.1:443#lan", pattern: "other" },
    { config: "not a url", pattern: "other" },
  ]});
  assert.equal(targets.length, 1);
  assert.deepEqual(targets[0], { id: "abc123", host: "example.com", port: 9443,
    pattern: "plain_domain_sni", name: "فنلاند 1", country: "",
    type: "plain_domain_sni", alive: false, youtube_ok: false,
    https_ok: false, quality_band: 2, scanner_verified: false,
    speed_mbps: 42.5 });
  assert.ok(!JSON.stringify(targets).includes("uuid-secret"));
  assert.ok(!JSON.stringify(targets).includes("vless://"));
  const many = extractTestTargets({ items: Array.from({ length: 600 },
    (_, i) => ({ id: `id${i}`, config: `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#x`,
                 pattern: "ss", display_name: `c${i}`, speed_mbps: 10 })) });
  assert.equal(many.length, 500);
}
console.log("test-target tests passed");

// --- 50 configs / my top 50 / single / initData / per-user store ---
{
  const mkItem = (i, qualified) => ({
    rank: i + 1, id: `cfg${i}`,
    config: `vless://uuid-${i}@host${i}.example.com:443#x`,
    display_name: `کانفیگ ${i}`, country_code: "DE",
    country_name_fa: "آلمان", country_flag: "🇩🇪",
    pattern: "plain_domain_sni", speed_mbps: 50 - i, latency_ms: 80 + i,
    iran_status: qualified ? "iran_home_ok" : "unknown",
    iran_qualified: qualified, source: "test",
  });
  // Qualified items are NOT first in the pool; top50 must lift them.
  const poolItems = Array.from({ length: 12 },
    (_, i) => mkItem(i, i >= 8));
  const pool = { generated_at: "2026-12-26T00:00:00Z", count: 12,
                 items: poolItems };
  // 50 list = Iran-qualified + usable ONLY; no speed-pool filler.
  assert.deepEqual(sortTop50Items(poolItems).map((i) => i.id),
    ["cfg8", "cfg9", "cfg10", "cfg11"]);
  const msgs = formatTop50Messages(pool);
  assert.equal(msgs.length, 2); // header + one chunk of 4
  assert.match(msgs[0], /4 کانفیگ زنده/);
  assert.match(msgs[0], /کاتالوگ روزانه/);
  assert.match(msgs[1], /✅ زنده/);
  assert.match(msgs[1], /🇩🇪 آلمان DE — پینگ اسکنر 88ms — سرعت دانلود \(تست کوتاه\) 42\.00 Mbps/);
  assert.match(msgs[1], /<code>vless:\/\/uuid-8@/);
  assert.doesNotMatch(msgs.join(" "), /uuid-0@/);
  assert.equal((msgs[1].match(/<code>/g) || []).length, 4);
  assert.equal(parseSingleCallback("single:cfg3"), "cfg3");
  assert.equal(parseSingleCallback("single:bad id!"), null);
  const entries = [{ item: poolItems[2], ms: 55 },
                   { item: poolItems[5], ms: 70 }];
  const myMsgs = formatMyTop50Messages(entries, pool.generated_at);
  assert.match(myMsgs[1], /زمان اتصال اینترنت تو: 55ms/);
  assert.deepEqual(myTop50ChunkKeyboard(entries, 0).inline_keyboard
    .map((r) => r[0].callback_data), ["single:cfg2", "single:cfg5"]);
  assert.match(myTop50ChunkKeyboard(entries, 0)
    .inline_keyboard[0][0].text, /ارسال تکی/);

  // fetchSpeedPool fallback chain: pool file -> top10.speed_pool -> items.
  const gh = (map) => async (url) => {
    const key = Object.keys(map).find((k) => String(url).includes(k));
    if (!key || map[key] === null) {
      return { ok: false, status: 404, json: async () => ({}) };
    }
    return { ok: true, status: 200, json: async () => map[key] };
  };
  const ghEnv = { GITHUB_TOKEN: "t", GITHUB_OWNER: "o", GITHUB_REPO: "r" };
  let got = await fetchSpeedPool(ghEnv, gh({
    "latest_speed_pool.json": pool, "latest_top10.json": { items: [] } }));
  assert.equal(got.items.length, 12);
  got = await fetchSpeedPool(ghEnv, gh({
    "latest_speed_pool.json": null,
    "latest_top10.json": { generated_at: "g", items: [poolItems[0]],
                           speed_pool: poolItems } }));
  assert.equal(got.items.length, 12); // embedded speed_pool wins
  got = await fetchSpeedPool(ghEnv, gh({
    "latest_speed_pool.json": null,
    "latest_top10.json": { generated_at: "g", items: [poolItems[0]] } }));
  assert.equal(got.items.length, 1);

  // Telegram WebApp initData HMAC validation.
  const botToken = "123456:test-bot-token";
  const user = JSON.stringify({ id: 456, first_name: "Milad" });
  const authDate = String(Math.floor(Date.now() / 1000));
  const fields = { auth_date: authDate, query_id: "AAE1", user };
  const check = Object.entries(fields).sort(([a], [b]) => a < b ? -1 : 1)
    .map(([k, v]) => `${k}=${v}`).join("\n");
  const secret = createHmac("sha256", "WebAppData").update(botToken).digest();
  const hash = createHmac("sha256", secret).update(check).digest("hex");
  const initData = new URLSearchParams({ ...fields, hash }).toString();
  const identity = await validateTelegramInitData(initData, botToken);
  assert.equal(identity.userId, 456);
  assert.equal(await validateTelegramInitData(
    initData.replace("456", "999"), botToken), null);
  assert.equal(await validateTelegramInitData(initData, "wrong"), null);
  assert.equal(await validateTelegramInitData("", botToken), null);

  // Per-user store via test-report, then mytop50 + single end-to-end.
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v),
  }});
  const userEnv = { ...env, ALLOWED_CHAT_IDS: "", ALLOWED_USER_IDS: "",
    TELEGRAM_BOT_TOKEN: botToken, TELEGRAM_WEBHOOK_SECRET: "wh-secret",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)),
    }) } };
  const reports = [
    { id: "cfg5", pattern: "plain_domain_sni", outcome: "ok", ms: 70 },
    { id: "cfg2", pattern: "plain_domain_sni", outcome: "ok", ms: 55 },
    { id: "cfg1", pattern: "plain_domain_sni", outcome: "timeout", ms: 4000 },
  ];
  const reportReq = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ initData, reports }) });
  reportReq.cf = { country: "IR", asn: 12345 };
  const reportRes = await handleTestReport(reportReq, userEnv);
  const reportData = await reportRes.json();
  assert.equal(reportData.personal, true);
  assert.equal(reportData.recorded, 3);
  const userHash = await hashUserId(456, "wh-secret");
  const storedUser = storage.get(`user:${userHash}`);
  assert.deepEqual(storedUser.top.map((t) => t.id), ["cfg2", "cfg5"]);
  assert.equal(storedUser.tested, 3);
  assert.equal(storedUser.ok_count, 2);
  assert.ok(![...storage.keys()].join(" ").includes("456"));
  // Non-Iran exit is rejected; anonymous stays aggregate-only.
  const foreignReq = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ initData, reports }) });
  foreignReq.cf = { country: "DE", asn: 999 };
  assert.equal((await (await handleTestReport(foreignReq, userEnv)).json())
    .recorded, 0);
  const anonReq = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ reports }) });
  anonReq.cf = { country: "IR", asn: 12345 };
  assert.equal((await (await handleTestReport(anonReq, userEnv)).json())
    .personal, false);

  const sent = [];
  async function userFetch(url, options = {}) {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("latest_speed_pool.json")) {
      return { ok: true, status: 200, json: async () => pool };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  const bodies = () => sent.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body));

  // Friend with no results gets the run-the-test hint.
  sent.length = 0;
  const empty = await handleUpdate({
    message: { text: "۵۰ تای برتر اینترنت من",
               chat: { id: 999 }, from: { id: 888 } },
  }, userEnv, userFetch);
  assert.equal(empty.action, "mytop50_empty");
  assert.match(bodies()[0].text, /تست از اینترنت من/);
  assert.match(bodies()[0].text, /VPN رو خاموش/);

  // Owner gets own lowest-ping configs with single buttons.
  sent.length = 0;
  const mine = await handleUpdate({
    message: { text: "/mytop50", chat: { id: 123 }, from: { id: 456 } },
  }, userEnv, userFetch);
  assert.equal(mine.action, "mytop50");
  assert.equal(mine.count, 2);
  const chunk = bodies()[1];
  assert.match(chunk.text, /uuid-2/);
  assert.ok(chunk.text.indexOf("uuid-2") < chunk.text.indexOf("uuid-5"));
  assert.deepEqual(chunk.reply_markup.inline_keyboard
    .map((r) => r[0].callback_data), ["single:cfg2", "single:cfg5"]);

  // Single callback sends exactly that one config alone.
  sent.length = 0;
  const single = await handleUpdate({
    callback_query: { id: "s1", data: "single:cfg5",
      from: { id: 456 }, message: { chat: { id: 123 } } },
  }, userEnv, userFetch);
  assert.equal(single.action, "single");
  assert.equal(bodies().length, 1);
  assert.match(bodies()[0].text, /uuid-5/);
  assert.doesNotMatch(bodies()[0].text, /uuid-2/);

  // Removed 50-configs button / new all-sub button -> sub links.
  sent.length = 0;
  const top50 = await handleUpdate({
    message: { text: "ساب همه کانفیگ‌ها", chat: { id: 123 }, from: { id: 456 } },
  }, userEnv, userFetch);
  assert.equal(top50.action, "all_sub");
  assert.equal(bodies().length, 1);
  assert.match(bodies()[0].text, /subs\/all/);

  // Test page: RTL dark UI, progress, concurrency/timeout, identity.
  const page = testPageHtml();
  assert.match(page, /dir="rtl"/);
  assert.match(page, /VPN رو خاموش کن/);
  assert.match(page, /MTProto/);
  assert.match(page, /Telegram\.WebApp\.initData/);
  assert.match(page, /Math\.min\(10/);
  assert.match(page, /probeOnce\(t,2500/);
  assert.doesNotMatch(page, /ms<1800\?'ok'/);
  assert.match(page, /test-batch\?offset=/);
  assert.match(page, /barFill/);
}
console.log("top50/mytop50/initData tests passed");

// Type filter: classification, counts, chunked messages.
{
  const items = [
    { id: "a", alive: true, protocol: "vless", transport: "tcp", security: "tls", pattern: "plain_domain_sni", speed_mbps: 10, config: "vless://a", display_name: "A" },
    { id: "b", alive: true, protocol: "vless", transport: "tcp", security: "reality", pattern: "reality_tcp", speed_mbps: 20, config: "vless://b", display_name: "B" },
    { id: "c", alive: true, protocol: "vless", transport: "ws", security: "tls", pattern: "tls_transport", speed_mbps: 5, config: "vless://c", display_name: "C" },
    { id: "d", alive: true, protocol: "trojan", transport: "grpc", security: "tls", pattern: "tls_transport", speed_mbps: 5, config: "trojan://d", display_name: "D" },
    { id: "e", alive: true, protocol: "ss", transport: "tcp", security: "", pattern: "ss", speed_mbps: 5, config: "ss://e", display_name: "E" },
    { id: "f", alive: true, protocol: "hysteria2", transport: "udp", security: "tls", pattern: "other", speed_mbps: 5, config: "hysteria2://f", display_name: "F" },
    { id: "g", alive: true, protocol: "vmess", transport: "xhttp", security: "tls", pattern: "tls_transport", speed_mbps: 5, config: "vmess://g", display_name: "G" },
  ];
  assert.deepEqual(items.map(configType),
    ["plain", "reality", "ws", "grpc", "ss", "hysteria2", "xhttp"]);
  const kb = typeKeyboard(items).inline_keyboard.flat();
  assert.ok(kb.some((b) => b.callback_data === "type:plain:0" && /\(1\)/.test(b.text)));
  assert.match(formatTypeMessages(items, "reality").join("\n"), /vless:\/\/b/);
  assert.doesNotMatch(formatTypeMessages(items, "reality").join("\n"), /vless:\/\/a/);
}
console.log("type filter tests passed");


// --- subscription links per country/type ---
{
  const items = [
    { id: "a1", alive: true, country_code: "DE", protocol: "vless",
      transport: "tcp", security: "reality", pattern: "reality_tcp",
      config: "vless://11111111-1111-4111-8111-111111111111@de.example.com:443#de" },
    { id: "a2", alive: true, country_code: "DE", protocol: "vless",
      transport: "ws", security: "tls", pattern: "tls_transport",
      config: "vless://22222222-2222-4222-8222-222222222222@de2.example.com:443#de2" },
    { id: "a3", alive: true, country_code: "FI", protocol: "vless",
      transport: "tcp", security: "reality", pattern: "reality_tcp",
      config: "vless://33333333-3333-4333-8333-333333333333@fi.example.com:443#fi" },
    { id: "a4", alive: false, country_code: "DE", config: "vless://44444444-4444-4444-8444-444444444444@dead.example.com:443#x" },
  ];
  assert.equal(filterSubscriptionItems(items, { country: "DE" }).length, 3); // all, incl. untested
  assert.equal(filterSubscriptionItems(items, { type: "reality" }).length, 2);
  assert.equal(filterSubscriptionItems(items,
    { country: "DE", type: "reality" }).length, 1);
  const decoded = Buffer.from(subscriptionBody(items.slice(0, 2)), "base64")
    .toString("utf8");
  assert.ok(decoded.includes("de.example.com"));
  // All subs are GitHub-hosted; only mine/<token> stays on Worker.
  const gh = "https://raw.githubusercontent.com/annalisa81h-cloud/testomuv2ra/main";
  assert.equal(subUrl({}, "DE"), `${gh}/subs/country/DE`);
  assert.equal(subUrl({}, "FI"), `${gh}/subs/country/FI`);
  assert.equal(subUrl({}, "??"), `${gh}/subs/country/unknown`);
  assert.equal(subUrl({}, "all"), `${gh}/subs/all`);
  assert.equal(subUrl({}, "alive"), `${gh}/subs/alive`);
  for (const t of ["plain","reality","ws","grpc","xhttp","trojan",
                   "vmess","ss","hysteria2","other"])
    assert.equal(subUrl({}, `type/${t}`), `${gh}/subs/type/${t}`);
  assert.equal(subUrl({}, "DE/reality"),
    `${gh}/subs/country-type/DE-reality`);
  assert.match(subUrl({}, "mine/abc"), /workers\.dev\/sub\/mine\/abc$/);
  // Endpoint shape with mocked catalog (GitHub contents fetch).
  const catalog = { generated_at: "2026-12-26T00:00:00Z", total: 4,
    type_keys: ["plain","reality","ws","grpc","xhttp","trojan","vmess","ss","hysteria2","other"],
    countries: {
      DE: { code: "DE", name_fa: "آلمان", flag: "🇩🇪", count: 3, alive_count: 2,
        links: [items[0].config, items[1].config, items[3].config].join("\n"),
        flags: "220", types: "129" },
      FI: { code: "FI", name_fa: "فنلاند", flag: "🇫🇮", count: 1, alive_count: 1,
        links: items[2].config, flags: "2", types: "1" },
    } };
  const fetchMock = async () => new Response(JSON.stringify(catalog),
    { status: 200, headers: { "content-type": "application/json" } });
  const env = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const res = await handleSubscription(
    new Request("https://x.workers.dev/sub/DE"), env, fetchMock);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /text\/plain/);
  assert.equal(res.headers.get("x-config-count"), "3");
  const body = Buffer.from(await res.text(), "base64").toString("utf8");
  assert.ok(body.includes("de.example.com") && !body.includes("fi.example.com"));
  const resType = await handleSubscription(
    new Request("https://x.workers.dev/sub/type/reality"), env, fetchMock);
  assert.equal(resType.headers.get("x-config-count"), "2");
  const resBad = await handleSubscription(
    new Request("https://x.workers.dev/sub/nope/x"), env, fetchMock);
  assert.equal(resBad.status, 404);
  // Unlimited inline base64 by default; plain only when explicitly asked.
  assert.equal(res.headers.get("content-disposition"), "inline");
  assert.equal(res.headers.get("profile-title"), "All-DE");
  assert.ok(res.headers.get("profile-update-interval"));
  assert.equal(res.headers.get("subscription-userinfo"), null);
  const many = Array.from({ length: 1001 }, (_, i) => ({
    config: `vless://00000000-0000-4000-8000-${String(i).padStart(12,"0")}@h${i}.example.com:443#کانفیگ ${i}` }));
  many.push({ config: "vless://broken" }, many[0]);
  assert.equal(subscriptionLines(many).length, 1001);
  const manyRes = subscriptionResponse(many, { title: "All-Configs" });
  assert.equal(manyRes.headers.get("content-disposition"), "inline");
  assert.equal(manyRes.headers.get("x-config-count"), "1001");
  assert.equal(Buffer.from(await manyRes.text(), "base64")
    .toString("utf8").trim().split("\n").length, 1001);
  const manyPlain = subscriptionResponse(many,
    { title: "All-Configs", plain: true });
  assert.equal(manyPlain.headers.get("content-disposition"), "inline");
  assert.ok((await manyPlain.text()).startsWith("vless://"));
  assert.equal(sanitizeConfigForSub("vless://77777777-7777-4777-8777-777777777777@h.example.com:99999#x"), "");
  assert.ok(sanitizeConfigForSub(
    "vless://11111111-1111-4111-8111-111111111111@h.example.com:443#اسم فارسی"));
}
console.log("subscription tests passed");

// --- vmess test-target host bug + full catalog helpers ---
{
  const vmessJson = Buffer.from(JSON.stringify(
    { v: "2", ps: "x", add: "45.33.32.156", port: "8443",
      id: "00000000-0000-0000-0000-000000000000", net: "tcp", tls: "tls" })
  ).toString("base64");
  const item = { id: "v1", alive: true, pattern: "tls_other",
    config: `vmess://${vmessJson}#x`, display_name: "V" };
  assert.deepEqual(parseConfigHostPort(item),
    { host: "45.33.32.156", port: 8443 });
  const targets = extractTestTargets({ items: [item,
    { id: "bad", alive: true, pattern: "tls_other",
      config: "vmess://!!!notbase64!!!", display_name: "B" }] });
  assert.equal(targets.length, 1);
  assert.equal(targets[0].host, "45.33.32.156");
  assert.ok(!JSON.stringify(targets).includes("00000000"));
  const payload = { countries: { DE: { code: "DE", name_fa: "آلمان",
    flag: "🇩🇪", count: 2, alive_count: 1,
    links: "vless://77777777-7777-4777-8777-777777777777@a.example.com:443#1\nvless://77777777-7777-4777-8777-777777777777@b.example.com:443#2",
    flags: "02", types: "11" } } };
  const all = catalogAllItems(payload);
  assert.equal(all.length, 2);
  assert.equal(all[0].alive, true); // alive first
  assert.equal(catalogEntryItems(payload.countries.DE, "DE")[0].alive, false);
}
console.log("vmess/catalog tests passed");

// --- personal test: full catalog targets, ref resolve, stored config, mine sub ---
{
  const catalog = { generated_at: "2026-12-26T01:00:00Z", total: 3,
    countries: { DE: { code: "DE", name_fa: "آلمان", flag: "🇩🇪", count: 3,
      alive_count: 1,
      links: ["vless://77777777-7777-4777-8777-777777777777@dead.example.com:443#d",
              "vless://77777777-7777-4777-8777-777777777777@alive.example.com:443#a",
              "vless://77777777-7777-4777-8777-777777777777@alive.example.com:443#dup-host"].join("\n"),
      flags: "020", types: "111" } } };
  const targets = extractCatalogTestTargets(catalog);
  assert.equal(targets.length, 2); // host:port deduped
  assert.equal(targets[0].host, "alive.example.com"); // alive first
  assert.ok(targets[0].ref.startsWith("DE."));
  assert.ok(!JSON.stringify(targets).includes("vless://"));
  const resolved = resolveCatalogRef(catalog, targets[0].ref, targets[0].id);
  assert.match(resolved.config, /alive\.example\.com/);
  assert.equal(resolveCatalogRef(catalog, targets[0].ref, "wrong"), null);
  // batch pagination shape
  const env2 = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const fetchMock = async () => new Response(JSON.stringify(catalog),
    { status: 200, headers: { "content-type": "application/json" } });
  const batchRes = await handleTestBatch(
    new Request("https://x/api/test-batch?offset=0&limit=1"), env2, fetchMock);
  const batchData = await batchRes.json();
  assert.equal(batchData.total, 2);
  assert.equal(batchData.targets.length, 1);
  assert.equal(batchData.next_offset, 1);
  // personal sub token round-trip via handleSubscription
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k), put: async (k, v) => storage.set(k, v) } });
  const userHash = await hashUserId(456, "wh-secret");
  storage.set(`user:${userHash}`, { top: [
    { id: "x1", ms: 300, score: 320, evidence: "tls", refined: true,
      successes: 3, loss: 0, scanner_alive: true, youtube_ok: true,
      speed_mbps: 8, quality_band: 0,
      config: "vless://55555555-5555-4555-8555-555555555555@mine.example.com:443#m" },
    { id: "x2", ms: 40, score: 100, evidence: "answered", refined: true,
      successes: 3, loss: 0,
      config: "vless://55555555-5555-4555-8555-555555555555@weak.example.com:443#w" }] });
  const env3 = { TELEGRAM_WEBHOOK_SECRET: "wh-secret",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)) }) } };
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const token = await personalSubToken(env3, userHash, exp);
  const mineRes = await handleSubscription(
    new Request(`https://x/sub/mine/${token}`), env3);
  assert.equal(mineRes.headers.get("x-config-count"), "1");
  const mineBody = Buffer.from(await mineRes.text(), "base64").toString();
  assert.ok(mineBody.includes("mine.example.com"));
  assert.ok(!mineBody.includes("weak.example.com")); // unconfirmed excluded
  const badRes = await handleSubscription(
    new Request("https://x/sub/mine/bad"), env3);
  assert.equal(badRes.status, 404);
}
console.log("personal-test catalog/sub tests passed");

// --- signed test session + catalog fallback (subs not empty) ---
{
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const uh = await hashUserId(456, "wh-secret");
  const tok = await testSessionToken({ TELEGRAM_WEBHOOK_SECRET: "wh-secret" }, uh, exp);
  assert.equal(await verifyTestSessionToken(
    { TELEGRAM_WEBHOOK_SECRET: "wh-secret" }, tok), uh);
  assert.equal(await verifyTestSessionToken(
    { TELEGRAM_WEBHOOK_SECRET: "other" }, tok), null);
  // report with token only (no initData) is personal
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k), put: async (k, v) => storage.set(k, v) } });
  const envT = { TELEGRAM_BOT_TOKEN: "123456:test-bot-token",
    TELEGRAM_WEBHOOK_SECRET: "wh-secret",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)) }) } };
  const req = new Request("https://x/api/test-report", { method: "POST",
    body: JSON.stringify({ token: tok, reports: [
      { id: "cfg9", pattern: "unknown", outcome: "ok", ms: 42 }] }) });
  req.cf = { country: "IR", asn: 1 };
  const data = await (await handleTestReport(req, envT)).json();
  assert.equal(data.personal, true);
  assert.equal(storage.get(`user:${uh}`).top[0].id, "cfg9");
  // catalog fallback: by-country 404 + counts-only embedded countries
  const top10 = { generated_at: "g", catalog_total: 999,
    countries: { DE: { count: 4000 } },
    alive_pool: [
      { id: "d1", alive: true, country_code: "DE", country_name_fa: "آلمان",
        flag: "🇩🇪", protocol: "vless", transport: "tcp", security: "tls",
        pattern: "plain_domain_sni", config: "vless://11111111-1111-4111-8111-111111111111@de.example.com:443#d" },
      { id: "u1", alive: true, country_code: "US",
        protocol: "vless", transport: "tcp", security: "reality",
        pattern: "reality_tcp", config: "vless://77777777-7777-4777-8777-777777777777@us.example.com:443#u" }],
    speed_pool: [], items: [] };
  const fetchMock = async (url) => String(url).includes("latest_by_country")
    ? new Response("nf", { status: 404 })
    : new Response(JSON.stringify(top10), { status: 200 });
  const envG = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const cat = await fetchCatalog(envG, fetchMock);
  assert.equal(cat.total, 2);
  assert.equal(cat.countries.DE.items.length, 1);
  const subRes = await handleSubscription(
    new Request("https://x/sub/DE"), envG, fetchMock);
  assert.equal(subRes.headers.get("x-config-count"), "1");
  assert.ok(Buffer.from(await subRes.text(), "base64").toString()
    .includes("de.example.com"));
  const plainRes = await handleSubscription(
    new Request("https://x/sub/all?format=plain"), envG, fetchMock);
  assert.ok((await plainRes.text()).includes("vless://"));
  // test button sends inline web_app with signed token
  const sent = [];
  const tgFetch = async (url, options = {}) => { sent.push({ url, options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) }; };
  const act = await handleUpdate({ message: {
    text: "تست از اینترنت من", chat: { id: 1 }, from: { id: 456 } } },
    envT, tgFetch);
  assert.equal(act.action, "test_link");
  const body = JSON.parse(sent[0].options.body);
  assert.match(body.reply_markup.inline_keyboard[0][0].web_app.url,
    /\/test\?t=[0-9a-f]{64}\.\d+\.[0-9a-f]{64}$/);
  const page2 = testPageHtml();
  assert.match(page2, /sessionToken/);
  assert.match(page2, /tgWebAppData/);
}
console.log("session-token/catalog-fallback tests passed");

// Full user flow: /start bottom web_app token -> test-batch ->
// report passed -> mytop50 button -> personal sub decodes.
{
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k), put: async (k, v) => storage.set(k, v) } });
  const top10 = { generated_at: "g", items: [], speed_pool: [],
    alive_pool: [
      { id: "a1", alive: true, country_code: "DE", display_name: "DE 1",
        protocol: "vless", transport: "tcp", security: "tls",
        pattern: "plain_domain_sni", youtube_ok: true, https_ok: true,
        sustained_mbps: 8, quality_band: 0,
        config: "vless://11111111-1111-4111-8111-111111111111@de.example.com:443?security=tls&type=tcp&sni=de.example.com#d" },
      { id: "a2", alive: true, country_code: "US", display_name: "US 1",
        protocol: "vless", transport: "tcp", security: "reality",
        pattern: "reality_tcp",
        config: "vless://77777777-7777-4777-8777-777777777777@us.example.com:443#u" }] };
  const sent = [];
  const flowFetch = async (url, options = {}) => {
    if (String(url).includes("api.github.com")) {
      return String(url).includes("latest_by_country")
        ? new Response("nf", { status: 404 })
        : new Response(JSON.stringify(top10), { status: 200 });
    }
    sent.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const envF = { TELEGRAM_BOT_TOKEN: "bt", TELEGRAM_WEBHOOK_SECRET: "wh",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)) }) } };
  const start = await handleUpdate({ message: {
    text: "/start", chat: { id: 7 }, from: { id: 42 } } }, envF, flowFetch);
  assert.equal(start.action, "start");
  const kb = JSON.parse(sent.find((c) => c.url.includes("sendMessage"))
    .options.body).reply_markup;
  const testBtn = kb.keyboard.flat().find((b) => b.text === "تست از اینترنت من");
  assert.ok(testBtn.web_app?.url, "bottom test button must be web_app");
  const token = new URL(testBtn.web_app.url).searchParams.get("t");
  assert.ok(await verifyTestSessionToken(envF, token));
  const batchRes = await handleTestBatch(
    new Request("https://x/api/test-batch?offset=0&limit=300"), envF, flowFetch);
  const batch = await batchRes.json();
  assert.equal(batch.total, 2);
  assert.ok(!JSON.stringify(batch).includes("vless://"));
  const reportReq = new Request("https://x/api/test-report", { method: "POST",
    body: JSON.stringify({ token, reports: batch.targets.map((t, i) => ({
      id: t.id, ref: t.ref, pattern: t.pattern,
      outcome: i === 0 ? "ok" : "timeout", ms: 268,
      evidence: "tls", successes: 3, refined: true, loss: 0 })) }) });
  reportReq.cf = { country: "IR", asn: 58224 };
  const report = await (await handleTestReport(reportReq, envF, flowFetch)).json();
  assert.equal(report.personal, true);
  assert.equal(report.stored_count, 1);
  assert.equal(report.passed.length, 1);
  assert.match(report.passed[0].config, /^vless:\/\//);
  assert.match(report.personal_sub_url, /\/sub\/mine\//);
  sent.length = 0;
  const mine = await handleUpdate({ message: {
    text: "۵۰ تای برتر اینترنت من", chat: { id: 7 }, from: { id: 42 } } },
    envF, flowFetch);
  assert.equal(mine.action, "mytop50");
  assert.equal(mine.count, 1);
  const mineText = sent.map((c) => JSON.parse(c.options.body).text).join("\n");
  assert.ok(mineText.includes("vless://11111111-1111-4111-8111-111111111111@de.example.com:443"));
  assert.ok(mineText.includes("/sub/mine/"));
  const subPath = new URL(report.personal_sub_url).pathname;
  const subRes = await handleSubscription(
    new Request("https://x" + subPath), envF, flowFetch);
  const decoded = Buffer.from(await subRes.text(), "base64").toString();
  assert.ok(decoded.includes("vless://11111111-1111-4111-8111-111111111111@de.example.com:443"));
  const page = testPageHtml();
  assert.match(page, /passedCard/);
  assert.match(page, /کپی کانفیگ/);
  assert.match(page, /personal_sub_url/);
}
console.log("full user-flow tests passed");

// Country pagination beyond 60 + help + empty sub clarity.
{
  const countries = {};
  for (let i = 0; i < 106; i += 1) {
    const code = String.fromCharCode(65 + Math.floor(i / 26)) + String.fromCharCode(65 + (i % 26));
    countries[code] = { code, name_fa: code, flag: "", count: 106 - i, alive_count: 1, items: [] };
  }
  const kb1 = countryKeyboard({ countries }, 0);
  assert.ok(JSON.stringify(kb1).includes("countrylist:40"));
  const kb3 = countryKeyboard({ countries }, 80);
  assert.ok(JSON.stringify(kb3).includes("countrylist:40"));
  assert.equal(kb3.inline_keyboard.flat().filter((b) => b.callback_data.startsWith("country:")).length, 26);
}
console.log("country pagination tests passed");

// --- QA audit regressions ---
{
  // chunkGroups reflects length-based splits, not a fixed stride.
  assert.deepEqual(chunkGroups(["a".repeat(2000), "b".repeat(2000), "c"]),
    [[0], [1, 2]]);
  // Long scanner ids must keep single: callback_data <= 64 bytes.
  const longId = itemId({ id: "a".repeat(64), config: "vless://77777777-7777-4777-8777-777777777777@h.example.com:443#x" });
  assert.ok(("single:" + longId).length <= 64);
  assert.equal(parseSingleCallback("single:" + longId), longId);
  // Proxy message with missing tcp stats must not crash.
  assert.match(formatProxyMessages({ items: [{
    channel: "iRoProxy", link: "https://t.me/proxy?server=x&port=443&secret=aa",
    tcp: null, tls: null }] }).join("\n"), /\?\/\?/);
  // Public status must not claim ok when the store is unavailable.
  assert.equal(publicStatus(null).ok, false);
  assert.equal(publicStatus(null).store_available, false);
  // Tokens fail closed without the webhook secret.
  const uh = await hashUserId(1, "");
  const exp = Math.floor(Date.now() / 1000) + 3600;
  assert.equal(await personalSubToken({}, uh, exp), "");
  assert.equal(await testSessionToken({}, uh, exp), "");
  assert.equal(await verifyPersonalSubToken({}, `${uh}.${exp}.${"0".repeat(64)}`), null);
  assert.equal(await verifyTestSessionToken({}, `${uh}.${exp}.${"0".repeat(64)}`), null);
  // Unknown-country sub is the GitHub unknown file (no-extension
  // alias, same as every other sub link the bot sends).
  assert.match(subUrl({}, "??"), /subs\/country\/unknown$/);
  const qqCatalog = { generated_at: "g", total: 1, countries: {
    "??": { code: "??", name_fa: "نامشخص", flag: "", count: 1, alive_count: 1,
      links: "vless://66666666-6666-4666-8666-666666666666@qq.example.com:443#q", flags: "2", types: "1" } } };
  const qqFetch = async () => new Response(JSON.stringify(qqCatalog), { status: 200 });
  const qqEnv = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const qqRes = await handleSubscription(
    new Request("https://x/sub/%3F%3F"), qqEnv, qqFetch);
  assert.equal(qqRes.headers.get("x-config-count"), "1");
  const malformed = await handleSubscription(
    new Request("https://x/sub/%E0%A4%A"), qqEnv, qqFetch);
  assert.equal(malformed.status, 404);
  // Catalog compact format: blank lines / CRLF must not shift flags.
  const blanky = catalogEntryItems({ code: "DE", name_fa: "آلمان", flag: "",
    links: "vless://77777777-7777-4777-8777-777777777777@a.example.com:443#1\r\n\r\nvless://77777777-7777-4777-8777-777777777777@b.example.com:443#2",
    flags: "002", types: "111" }, "DE");
  assert.equal(blanky.length, 2);
  assert.equal(blanky[1].alive, true);
  assert.ok(!blanky[0].config.includes("\r"));
  // Old items-format entries get country fields filled from entry.
  const filled = catalogEntryItems({ code: "DE", name_fa: "آلمان", flag: "🇩🇪",
    items: [{ config: "vless://77777777-7777-4777-8777-777777777777@a.example.com:443#1", alive: true }] }, "DE");
  assert.equal(filled[0].country_code, "DE");
  assert.equal(filterSubscriptionItems(filled, { country: "DE" }).length, 1);
  // Country page: alive first even if scanner order is not, and
  // stale offsets clamp to the last page.
  const unsorted = { generated_at: "g", countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "🇩🇪", count: 2, alive_count: 1,
    links: "vless://77777777-7777-4777-8777-777777777777@dead.example.com:443#d\nvless://77777777-7777-4777-8777-777777777777@alive.example.com:443#a",
    flags: "02", types: "11" } } };
  const countryText = formatCountryMessages(unsorted, "DE").join("\n");
  assert.ok(countryText.indexOf("alive.example.com")
    < countryText.indexOf("dead.example.com"));
  const many = { generated_at: "g", countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 60, alive_count: 0,
    links: Array.from({ length: 60 },
      (_, i) => `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`).join("\n"),
    flags: "0".repeat(60), types: "1".repeat(60) } } };
  assert.match(formatCountryMessages(many, "DE", 9999)[0], /51 تا 60 از 60/);
  const typeItems = Array.from({ length: 60 }, (_, i) => ({
    id: `t${i}`, alive: true, type: "reality",
    config: `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`, display_name: `c${i}` }));
  assert.match(formatTypeMessages(typeItems, "reality", 9999)[0], /51 تا 60 از 60/);
  // Country keyboard stale offset clamps instead of empty keyboard.
  const countries = {};
  for (let i = 0; i < 106; i += 1) {
    const code = String.fromCharCode(65 + Math.floor(i / 26))
      + String.fromCharCode(65 + (i % 26));
    countries[code] = { code, name_fa: code, flag: "", count: 106 - i, items: [] };
  }
  const clampedKb = countryKeyboard({ countries }, 9999);
  assert.ok(clampedKb.inline_keyboard.flat()
    .some((b) => b.callback_data.startsWith("country:")));
  assert.ok(JSON.stringify(clampedKb).includes("countrylist:40"));
  // setupBotMenu: one failing call must not block the other.
  const menuCalls = [];
  const menuFetch = async (url) => {
    menuCalls.push(String(url));
    return String(url).includes("setMyCommands")
      ? { ok: false, status: 400, json: async () => ({ ok: false }) }
      : { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  assert.equal(await setupBotMenu({ TELEGRAM_BOT_TOKEN: "t" }, menuFetch, 1), false);
  assert.ok(menuCalls.some((u) => u.includes("setChatMenuButton")));
}
console.log("qa unit regressions passed");

{
  // Duplicate webhook delivery (Telegram retry) is ignored.
  const sent = [];
  const dupFetch = async (url, options = {}) => {
    sent.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const dupEnv = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s" };
  const upd = { update_id: 987654321,
    message: { text: "/help", chat: { id: 5, type: "private" }, from: { id: 6 } } };
  assert.equal((await handleUpdate(upd, dupEnv, dupFetch)).action, "help");
  const again = await handleUpdate(upd, dupEnv, dupFetch);
  assert.equal(again.duplicate, true);
  assert.equal(sent.filter((c) => c.url.includes("sendMessage")).length, 1);

  // 429 retry body must not carry internal fields.
  const bodies429 = [];
  let first429 = true;
  const fetch429 = async (url, options = {}) => {
    bodies429.push(JSON.parse(options.body));
    if (first429) {
      first429 = false;
      return { ok: false, status: 429, json: async () => ({
        ok: false, parameters: { retry_after: 0 } }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  await handleUpdate({ message: { text: "/help",
    chat: { id: 5, type: "private" }, from: { id: 6 } } }, dupEnv, fetch429);
  assert.equal(bodies429.length, 2);
  assert.ok(!("__retried" in bodies429[1]));

  // Failed answerCallbackQuery must not block the requested action.
  const topPayload = { generated_at: "g", items: Array.from({ length: 10 },
    (_, i) => ({ id: `c${i}`, display_name: `c${i}`,
      config: `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`,
      pattern: i < 5 ? "plain_domain_sni" : "ss",
      latency_ms: 50, speed_mbps: 10, alive: true })) };
  const sent2 = [];
  const fetchAns = async (url, options = {}) => {
    const u = String(url); sent2.push({ url: u, options });
    if (u.includes("answerCallbackQuery")) {
      return { ok: false, status: 400, json: async () => ({ ok: false }) };
    }
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => topPayload };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const ghEnv = { ...dupEnv, GITHUB_OWNER: "o", GITHUB_REPO: "r",
    GITHUB_TOKEN: "t" };
  const topRes = await handleUpdate({ callback_query: { id: "q1",
    data: "top10", from: { id: 6 }, message: { chat: { id: 5 } } } },
    ghEnv, fetchAns);
  assert.equal(topRes.action, "all_sub");
  // Feedback pattern follows the chunk's first item (item 6 = ss).
  const fbData = sent2.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body)
      .reply_markup?.inline_keyboard?.[0]?.[0]?.callback_data)
    .filter(Boolean);
  assert.deepEqual(fbData, []);

  // Unknown callback + disallowed countrylist still get an answer.
  sent2.length = 0;
  const unknown = await handleUpdate({ callback_query: { id: "q2",
    data: "bogus", from: { id: 6 }, message: { chat: { id: 5 } } } },
    ghEnv, fetchAns);
  assert.equal(unknown.ignored, true);
  assert.ok(sent2.some((c) => c.url.includes("answerCallbackQuery")));
  sent2.length = 0;
  const denied = await handleUpdate({ callback_query: { id: "q3",
    data: "countrylist:40", from: { id: 6 }, message: { chat: { id: 5 } } } },
    { ...ghEnv, ALLOWED_CHAT_IDS: "111" }, fetchAns);
  assert.equal(denied.ignored, true);
  assert.ok(sent2.some((c) => c.url.includes("answerCallbackQuery")));

  // Group chats: no signed token in keyboard, personal features private-only.
  const groupSent = [];
  const groupFetch = async (url, options = {}) => {
    groupSent.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const groupChat = { id: -100123, type: "supergroup" };
  await handleUpdate({ message: { text: "/start", chat: groupChat,
    from: { id: 6 } } }, dupEnv, groupFetch);
  const startBody = JSON.parse(groupSent
    .find((c) => c.url.includes("sendMessage")).options.body);
  const testBtn = startBody.reply_markup.keyboard.flat()
    .find((b) => b.text === "تست از اینترنت من");
  assert.equal(testBtn.web_app, undefined);
  assert.equal((await handleUpdate({ message: { text: "/test",
    chat: groupChat, from: { id: 6 } } }, dupEnv, groupFetch)).action,
    "test_private_only");
  assert.equal((await handleUpdate({ message: { text: "/mine",
    chat: groupChat, from: { id: 6 } } }, dupEnv, groupFetch)).action,
    "mytop50_private_only");
}
console.log("qa update regressions passed");

{
  // My-top50 single buttons align with actual (length-split) chunks.
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k), put: async (k, v) => storage.set(k, v) } });
  const userHash = await hashUserId(42, "wh");
  storage.set(`user:${userHash}`, { top: Array.from({ length: 5 }, (_, i) => ({
    id: `cfg${i}`, ms: 50 + i, ts: Date.now(),
    config: `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443?x=${"a".repeat(1100)}#${i}`,
    name: `c${i}` })) });
  const sent = [];
  const flowFetch = async (url, options = {}) => {
    if (String(url).includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => ({
        generated_at: "g", items: [], alive_pool: [], speed_pool: [] }) };
    }
    sent.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const envM = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "wh",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)) }) } };
  const mine = await handleUpdate({ message: {
    text: "۵۰ تای برتر اینترنت من", chat: { id: 7, type: "private" },
    from: { id: 42 } } }, envM, flowFetch);
  assert.equal(mine.count, 5);
  const bodies = sent.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body));
  let buttonCount = 0;
  for (const body of bodies.slice(1)) {
    for (const row of body.reply_markup.inline_keyboard) {
      buttonCount += 1;
      const idx = row[0].callback_data.replace("single:cfg", "");
      assert.ok(body.text.includes(`h${idx}.example.com`),
        `button cfg${idx} must be in its own message chunk`);
    }
  }
  assert.equal(buttonCount, 5);

  // DO: latest retest wins (best-ever ms pinned weak configs);
  // legacy entries expire.
  const storage2 = new Map();
  const store2 = new ProxyStore({ storage: {
    get: async (k) => storage2.get(k), put: async (k, v) => storage2.set(k, v) } });
  const uh2 = "b".repeat(64);
  storage2.set(`user:${uh2}`, {
    updated_at: new Date(Date.now() - 20 * 86400e3).toISOString(),
    top: [
      { id: "keep", ms: 10, ts: Date.now() - 13 * 86400e3,
        config: "vless://77777777-7777-4777-8777-777777777777@k.example.com:443#k" },
      { id: "legacy", ms: 20, config: "vless://77777777-7777-4777-8777-777777777777@l.example.com:443#l" },
    ] });
  await store2.fetch(new Request("https://x/browser-report", {
    method: "POST", body: JSON.stringify({ asn: "1", user_hash: uh2,
      reports: [{ id: "keep", pattern: "unknown", outcome: "ok", ms: 99,
        config: "vless://77777777-7777-4777-8777-777777777777@k.example.com:443#k" }] }) }));
  const merged = storage2.get(`user:${uh2}`).top;
  assert.deepEqual(merged.map((t) => t.id), ["keep"]);
  assert.equal(merged[0].ms, 99); // latest evidence, not best-ever
  assert.ok(Date.now() - merged[0].ts < 60000);
  // DO latest: thinner PUT must not overwrite fuller fresh list.
  const mkLatest = (n) => new Request("https://x/latest", { method: "PUT",
    body: JSON.stringify({ generated_at: new Date().toISOString(),
      items: Array.from({ length: n }, (_, i) => ({ channel: "x",
        link: `https://t.me/proxy?server=m${n}-${i}.example&port=443&secret=${"77".repeat(16)}` })) }) });
  await store2.fetch(mkLatest(2));
  const kept = await (await store2.fetch(mkLatest(1))).json();
  assert.equal(kept.kept_previous, true);
  assert.equal(storage2.get("latest").items.length, 3); // fresh + carried accumulate to 100

  // Concurrent subscriptions share one GitHub catalog fetch.
  let ghCalls = 0;
  const catalog = { generated_at: "g", total: 1, countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 1, alive_count: 1,
    links: "vless://11111111-1111-4111-8111-111111111111@de.example.com:443#d", flags: "2", types: "1" } } };
  const countingFetch = async () => {
    ghCalls += 1;
    return new Response(JSON.stringify(catalog), { status: 200 });
  };
  const envG = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const [r1, r2] = await Promise.all([
    handleSubscription(new Request("https://x/sub/DE"), envG, countingFetch),
    handleSubscription(new Request("https://x/sub/DE"), envG, countingFetch),
  ]);
  assert.equal(r1.status, 200); assert.equal(r2.status, 200);
  assert.equal(ghCalls, 1);

  // Empty personal sub is a clear 404, not an empty 200.
  const uh3 = await hashUserId(9, "wh");
  storage.set(`user:${uh3}`, { top: [] });
  const exp3 = Math.floor(Date.now() / 1000) + 3600;
  const tok3 = await personalSubToken(envM, uh3, exp3);
  const emptyMine = await handleSubscription(
    new Request(`https://x/sub/mine/${tok3}`), envM);
  assert.equal(emptyMine.status, 404);
  assert.equal(emptyMine.headers.get("x-config-count"), "0");

  // Test-report: oversized body 413; expired token noted.
  const big = new Request("https://x/api/test-report", { method: "POST",
    body: JSON.stringify({ reports: [], pad: "x".repeat(300000) }) });
  big.cf = { country: "IR", asn: 1 };
  assert.equal((await handleTestReport(big, envM)).status, 413);
  const expiredTok = `${uh3}.${Math.floor(Date.now() / 1000) - 10}.${"0".repeat(64)}`;
  const expReq = new Request("https://x/api/test-report", { method: "POST",
    body: JSON.stringify({ token: expiredTok, reports: [] }) });
  expReq.cf = { country: "IR", asn: 1 };
  const expData = await (await handleTestReport(expReq, envM)).json();
  assert.equal(expData.auth_note, "token_expired");
  assert.equal(expData.personal, false);

  // Test-batch floors fractional offset/limit.
  const batchCatalog = { generated_at: "g", total: 3, countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 3, alive_count: 3,
    links: [0, 1, 2].map((i) => `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`).join("\n"),
    flags: "222", types: "111" } } };
  const batchRes = await handleTestBatch(
    new Request("https://x/api/test-batch?offset=1.9&limit=1.9"), envG,
    async () => new Response(JSON.stringify(batchCatalog), { status: 200 }));
  const batchData = await batchRes.json();
  assert.equal(batchData.offset, 1);
  assert.equal(batchData.targets.length, 1);
  assert.equal(batchData.next_offset, 2);
}
console.log("qa store/sub regressions passed");

{
  // Default fetch: webhook fails closed without secret; HEAD /test.
  const worker = (await import("../telegram_webhook/worker.js")).default;
  const noSecret = await worker.fetch(new Request("https://x/", {
    method: "POST", body: "{}" }), {}, {});
  assert.equal(noSecret.status, 503);
  const wrongSecret = await worker.fetch(new Request("https://x/", {
    method: "POST", body: "{}",
    headers: { "x-telegram-bot-api-secret-token": "nope" } }),
    { TELEGRAM_WEBHOOK_SECRET: "right" }, {});
  assert.equal(wrongSecret.status, 403);
  const head = await worker.fetch(
    new Request("https://x/test", { method: "HEAD" }), {}, {});
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
  assert.equal(head.headers.get("referrer-policy"), "no-referrer");
  const slash = await worker.fetch(
    new Request("https://x/test/"), {}, {});
  assert.equal(slash.status, 200);
  assert.match(await slash.text(), /تست کانفیگ/);
}
console.log("qa routing regressions passed");

// Empty live proxy result is cooldown-cached, not re-probed per press.
{
  let channelFetches = 0;
  const emptyFetch = async (url) => {
    if (String(url).startsWith("https://t.me/s/")) {
      channelFetches += 1;
      return { ok: true, status: 200, text: async () => "<html></html>",
        json: async () => ({}) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const envP = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s" };
  const press = () => handleUpdate({ message: { text: "پروکسی",
    chat: { id: 5, type: "private" }, from: { id: 6 } } }, envP, emptyFetch);
  assert.equal((await press()).count, 0);
  const afterFirst = channelFetches;
  assert.ok(afterFirst > 0);
  assert.equal((await press()).count, 0);
  assert.equal(channelFetches, afterFirst);
}
console.log("qa proxy cooldown regression passed");

{
  // /sub/alive excludes untested configs (top50 header promise).
  const catalog = { generated_at: "g", total: 2, countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 2, alive_count: 1,
    links: "vless://77777777-7777-4777-8777-777777777777@alive.example.com:443#a\nvless://77777777-7777-4777-8777-777777777777@dead.example.com:443#d",
    flags: "20", types: "11" } } };
  const envG = { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const fetchMock = async () => new Response(JSON.stringify(catalog), { status: 200 });
  const aliveRes = await handleSubscription(
    new Request("https://x/sub/alive"), envG, fetchMock);
  assert.equal(aliveRes.headers.get("x-config-count"), "1");
  assert.ok(!Buffer.from(await aliveRes.text(), "base64").toString()
    .includes("dead.example.com"));
  const allRes = await handleSubscription(
    new Request("https://x/sub/all"), envG, fetchMock);
  assert.equal(allRes.headers.get("x-config-count"), "2");
  // Test-host hardening: CGNAT/reserved/loopback forms rejected,
  // trailing-dot domains accepted.
  assert.equal(validTestHost("100.64.1.1"), "");
  assert.equal(validTestHost("224.0.0.1"), "");
  assert.equal(validTestHost("0:0:0:0:0:0:0:1"), "");
  assert.equal(validTestHost("example.com."), "example.com");
  assert.equal(parseConfigHostPort(
    { host: "example.com", port: 443.5, config: "vless://77777777-7777-4777-8777-777777777777@example.com:443#x" }).port, 443);
}
console.log("qa alive-sub/host regressions passed");
assert.match(testPageHtml(), /token_expired/);
console.log("qa auth-note page regression passed");

// --- QA audit round 2 regressions ---
{
  const sent = [];
  const emptyGh = { generated_at: "g", items: [], alive_pool: [],
    speed_pool: [], countries: {} };
  const mockFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => emptyGh };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const envQ = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" };
  const bodies = () => sent.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body));

  // Personal features stay private even when chat.type is absent
  // (negative group id decides); no signed token leaks to a group.
  assert.equal((await handleUpdate({ message: { text: "/mine",
    chat: { id: -1001 }, from: { id: 6 } } }, envQ, mockFetch)).action,
    "mytop50_private_only");
  assert.equal((await handleUpdate({ message: { text: "/test",
    chat: { id: -1001 }, from: { id: 6 } } }, envQ, mockFetch)).action,
    "test_private_only");
  assert.ok(!JSON.stringify(bodies()).includes("web_app"));

  // Commands addressed to another bot are ignored in groups;
  // ours (any case) still work.
  sent.length = 0;
  assert.equal((await handleUpdate({ message: {
    text: "/help@SomeOtherBot",
    chat: { id: -1001, type: "supergroup" }, from: { id: 6 } } },
    envQ, mockFetch)).ignored, true);
  assert.equal(bodies().length, 0);
  assert.equal((await handleUpdate({ message: {
    text: "/HELP@muv2tester_bot",
    chat: { id: 5, type: "private" }, from: { id: 6 } } },
    envQ, mockFetch)).action, "help");

  // Empty top50 must not advertise an alive sub link.
  sent.length = 0;
  const emptyTop50 = await handleUpdate({ message: { text: "/top50",
    chat: { id: 5, type: "private" }, from: { id: 6 } } },
    envQ, mockFetch);
  assert.equal(emptyTop50.action, "all_sub");
  assert.ok(bodies()[0].text.includes("subs/all"));

  // Empty countries: reply keyboard, never an empty inline_keyboard
  // (Telegram rejects it).
  sent.length = 0;
  await handleUpdate({ message: { text: "/countries",
    chat: { id: 5, type: "private" }, from: { id: 6 } } },
    envQ, mockFetch);
  assert.ok(bodies()[0].reply_markup.keyboard);
  assert.equal(bodies()[0].reply_markup.inline_keyboard, undefined);

  // Counts-only by-country catalog falls back to alive pools.
  const countsOnlyFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("latest_by_country")) {
      return { ok: true, status: 200, json: async () => ({
        generated_at: "g", total: 4000,
        countries: { DE: { code: "DE", count: 4000 } } }) };
    }
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => ({
        generated_at: "g", countries: { DE: { count: 4000 } },
        alive_pool: [{ id: "d1", alive: true, country_code: "DE",
          country_name_fa: "آلمان", pattern: "plain_domain_sni",
          config: "vless://11111111-1111-4111-8111-111111111111@de.example.com:443#d" }],
        speed_pool: [], items: [] }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  sent.length = 0;
  await handleUpdate({ message: { text: "/countries",
    chat: { id: 5, type: "private" }, from: { id: 6 } } },
    envQ, countsOnlyFetch);
  assert.ok(JSON.stringify(bodies()[0].reply_markup)
    .includes("country:DE:0"));

  // One failing chunk must not lose the rest of the list.
  const topPayload = { generated_at: "g", items: Array.from(
    { length: 10 }, (_, i) => ({ id: `c${i}`, display_name: `c${i}`,
      config: `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`,
      pattern: "plain_domain_sni", latency_ms: 50, speed_mbps: 10,
      alive: true })) };
  sent.length = 0;
  const flakyFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => topPayload };
    }
    if (u.includes("sendMessage")
        && JSON.parse(options.body).text.includes("c9")) {
      return { ok: false, status: 400,
        json: async () => ({ ok: false, description: "too long" }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const partial = await handleUpdate({ message: {
    text: "دریافت ۱۰ کانفیگ برتر",
    chat: { id: 5, type: "private" }, from: { id: 6 } } },
    envQ, flakyFetch);
  assert.equal(partial.action, "all_sub");
  assert.ok(bodies().some((b) => b.text.includes("subs/all")));

  // A network-failed answerCallbackQuery must not block the action.
  sent.length = 0;
  const ansFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("answerCallbackQuery")) throw new Error("net down");
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => topPayload };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  assert.equal((await handleUpdate({ callback_query: { id: "q9",
    data: "top10", from: { id: 6 }, message: { chat: { id: 5 } } } },
    envQ, ansFetch)).action, "all_sub");
}
console.log("qa2 update regressions passed");

{
  // Proxy extraction: private/huge-secret links dropped, repost is
  // the freshest sighting, underscore hosts still accepted.
  const html = [
    "https://t.me/proxy?server=127.0.0.1&port=443&secret=aa",
    "https://t.me/proxy?server=192.168.1.1&port=443&secret=aa",
    `https://t.me/proxy?server=a.example.com&port=443&secret=${"a".repeat(5000)}`,
    "https://t.me/proxy?server=dup.example.com&port=443&secret=11111111111111111111111111111111",
    "https://t.me/proxy?server=mid.example.com&port=443&secret=11111111111111111111111111111111",
    "https://t.me/proxy?server=dup.example.com&port=443&secret=11111111111111111111111111111111",
    "https://t.me/proxy?server=my_proxy.example.com&port=443&secret=11111111111111111111111111111111",
  ].map((u) => `<a href="${u}">x</a>`).join("\n");
  assert.deepEqual(extractProxyLinks(html, "c").map((p) => p.server),
    ["my_proxy.example.com", "dup.example.com", "mid.example.com"]);
  // Link-less / malformed stored proxies cannot produce NaN text.
  const proxyText = formatProxyMessages({ items: [
    { channel: "c", link: "https://t.me/proxy?server=x.example.com&port=443&secret=aa",
      tcp: { ok: "x", tested: 5, latency: "y" } },
    { channel: "c" }] }).join("\n");
  assert.match(proxyText, /۱ پروکسی/);
  assert.doesNotMatch(proxyText, /NaN/);

  // Test-host hardening: octal IPv4, invalid/mapped/documentation
  // IPv6 and reserved names rejected; public literals accepted.
  for (const bad of ["0177.0.0.1", "1:2:3", "12345::1", "::ffff:7f00:1",
      "2001:db8::1", "fe80::1", "fd00::1", "::1", "203.0.113.9",
      "198.51.100.2", "foo.internal", "a".repeat(64) + ".example.com"]) {
    assert.equal(validTestHost(bad), "", bad);
  }
  assert.equal(validTestHost("::ffff:808:808"), "::ffff:808:808");
  assert.equal(validTestHost("2606:4700:4700::1111"),
    "2606:4700:4700::1111");

  // Catalog test-target cache is per payload, not generated_at+total.
  const mkCat = (host) => ({ generated_at: "g", total: 1, countries: {
    DE: { code: "DE", name_fa: "x", flag: "", count: 1,
      links: `vless://77777777-7777-4777-8777-777777777777@${host}:443#a`, flags: "2", types: "0" } } });
  assert.equal(extractCatalogTestTargets(mkCat("one.example.com"))[0].host,
    "one.example.com");
  assert.equal(extractCatalogTestTargets(mkCat("two.example.com"))[0].host,
    "two.example.com");

  // Null / config-less items and newline injection are filtered.
  assert.match(formatTop10Messages({ items: [null, { id: "x" }] })[0],
    /فعلاً/);
  assert.equal(Buffer.from(subscriptionBody(
    [{ config: "vless://a\nvless://evil" }]), "base64").toString(), "");
  assert.doesNotMatch(formatStatusMessage(
    { items: [], generated_at: "g", catalog_total: "<b>x</b>",
      type_counts: { plain: "<i>y</i>" } }, null), /<b>x<\/b>|<i>y<\/i>/);

  // Test URL: stale t= replaced, token stays before the fragment.
  const testUrl = await testPageUrlForUser(
    { TELEGRAM_WEBHOOK_SECRET: "s",
      TEST_PAGE_URL: "https://x/test?t=old#frag" }, 6);
  assert.ok(testUrl.startsWith("https://x/test?t="));
  assert.ok(testUrl.endsWith("#frag"));
  assert.equal((testUrl.match(/t=/g) || []).length, 1);
  assert.ok(!testUrl.includes("t=old"));

  // Test page: apiBase cannot break out of the inline script, the
  // start loop re-checks the exit country, batches are no-store.
  assert.doesNotMatch(testPageHtml("</script><script>alert(1)"),
    /<\/script><script>alert/);
  assert.match(testPageHtml(), /b\.exit\.country!=='IR'/);
  assert.match(testPageHtml(), /cache:'no-store'/);

  // storeProxies failure is reported, not thrown (cron path).
  assert.equal(await storeProxies({ PROXY_STORE: {
    idFromName: () => "id",
    get: () => ({ fetch: async () => { throw new Error("do down"); } }),
  } }, { items: [{ channel: "c" }] }), false);
}
console.log("qa2 unit regressions passed");

{
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k), put: async (k, v) => storage.set(k, v) } });
  const envS = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "wh",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)) }) } };
  const sent = [];
  const mockFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => ({
        generated_at: "g", items: [], alive_pool: [], speed_pool: [],
        countries: {} }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const bodies = () => sent.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body));

  // Feedback dedupe is per chat: same message_id in two chats both
  // count, a repeat in the same chat does not.
  const vote = (chatId) => handleUpdate({ callback_query: {
    id: `v${chatId}-${Math.random()}`, data: "fb:config:ss:ok",
    from: { id: 6 }, message: { chat: { id: chatId }, message_id: 7 } } },
    envS, mockFetch);
  await vote(111); await vote(222); await vote(111);
  assert.equal(storage.get("feedback")["config:ss"].ok, 2);

  // Personal single: never to a group, never after the 14d window.
  const userHash = await hashUserId(6, "wh");
  storage.set(`user:${userHash}`, { top: [{ id: "cfgX", ms: 10,
    ts: Date.now(), config: "vless://77777777-7777-4777-8777-777777777777@personal.example.com:443#p" }] });
  const single = (chatId) => handleUpdate({ callback_query: {
    id: `s${chatId}`, data: "single:cfgX", from: { id: 6 },
    message: { chat: { id: chatId } } } }, envS, mockFetch);
  sent.length = 0;
  assert.equal((await single(-1001)).action, "single_missing");
  assert.ok(!JSON.stringify(bodies()).includes("personal.example.com"));
  assert.equal((await single(5)).action, "single");
  storage.set(`user:${userHash}`, { top: [{ id: "cfgX", ms: 10,
    ts: Date.now() - 20 * 86400e3,
    config: "vless://77777777-7777-4777-8777-777777777777@personal.example.com:443#p" }] });
  assert.equal((await single(5)).action, "single_missing");

  // Personal sub tolerates a trailing slash.
  storage.set(`user:${userHash}`, { top: [{ id: "cfgX", ms: 300,
    score: 320, evidence: "tls", refined: true, successes: 3, loss: 0,
    scanner_alive: true, youtube_ok: true, speed_mbps: 8,
    quality_band: 0,
    ts: Date.now(), config: "vless://77777777-7777-4777-8777-777777777777@personal.example.com:443#p" }] });
  const tok = await personalSubToken(envS, userHash,
    Math.floor(Date.now() / 1000) + 3600);
  const slashRes = await handleSubscription(
    new Request(`https://x/sub/mine/${tok}/`), envS);
  assert.equal(slashRes.status, 200);
  assert.equal(slashRes.headers.get("x-config-count"), "1");

  // Test-report: duplicate ids recorded once; non-IR rejected
  // before any catalog fetch.
  let ghCalls = 0;
  const countingFetch = async () => {
    ghCalls += 1;
    return new Response(JSON.stringify({ generated_at: "g",
      countries: {}, items: [], alive_pool: [], speed_pool: [] }),
      { status: 200 });
  };
  const dupReq = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ reports: [
      { id: "cfg1", pattern: "ss", outcome: "ok", ms: 10 },
      { id: "cfg1", pattern: "ss", outcome: "ok", ms: 10 },
      { id: "cfg2", pattern: "ss", outcome: "timeout", ms: 10 }] }) });
  dupReq.cf = { country: "IR", asn: 1 };
  const dupData = await (await handleTestReport(
    dupReq, envS, countingFetch)).json();
  assert.equal(dupData.recorded, 2);
  ghCalls = 0;
  const foreignReq = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ reports: [
      { id: "cfg1", pattern: "ss", outcome: "ok", ms: 10 }] }) });
  foreignReq.cf = { country: "DE", asn: 1 };
  const foreignData = await (await handleTestReport(
    foreignReq, envS, countingFetch)).json();
  assert.equal(foreignData.recorded, 0);
  assert.equal(ghCalls, 0);

  // Test-batch: limit=0 clamps to 1 (not the 300 default), no-store.
  const batchCatalog = { generated_at: "g", total: 3, countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 3, alive_count: 3,
    links: [0, 1, 2].map((i) => `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`)
      .join("\n"), flags: "222", types: "111" } } };
  const batchRes = await handleTestBatch(
    new Request("https://x/api/test-batch?limit=0"),
    { GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t" },
    async () => new Response(JSON.stringify(batchCatalog),
      { status: 200 }));
  assert.equal((await batchRes.json()).targets.length, 1);
  assert.equal(batchRes.headers.get("cache-control"), "no-store");

  // Type pagination totals use the deduped list: no phantom page.
  const dupLinks = [...Array.from({ length: 49 },
    (_, i) => `vless://77777777-7777-4777-8777-777777777777@h${i}.example.com:443#${i}`),
    ...Array(11).fill("vless://77777777-7777-4777-8777-777777777777@h0.example.com:443#0")];
  const dupCatalog = { generated_at: "g", total: 60, countries: { DE: {
    code: "DE", name_fa: "آلمان", flag: "", count: 60, alive_count: 60,
    links: dupLinks.join("\n"), flags: "2".repeat(60),
    types: "1".repeat(60) } } };
  sent.length = 0;
  const typeFetch = async (url, options = {}) => {
    const u = String(url); sent.push({ url: u, options });
    if (u.includes("api.github.com")) {
      return { ok: true, status: 200, json: async () => dupCatalog };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  const typeRes = await handleUpdate({ callback_query: { id: "t1",
    data: "type:reality:0", from: { id: 6 },
    message: { chat: { id: 5 } } } }, envS, typeFetch);
  assert.equal(typeRes.total, 49);
  assert.ok(!JSON.stringify(bodies()).includes("type:reality:50"));

  // HEAD / and /status.json routing + headers.
  const worker = (await import("../telegram_webhook/worker.js")).default;
  const headRoot = await worker.fetch(
    new Request("https://x/", { method: "HEAD" }), {}, {});
  assert.equal(headRoot.status, 200);
  assert.equal(await headRoot.text(), "");
  const headStatus = await worker.fetch(
    new Request("https://x/status.json", { method: "HEAD" }), {}, {});
  assert.equal(headStatus.headers.get("cache-control"), "no-store");
}
console.log("qa2 store/sub regressions passed");

// --- qa3 proxy quantity/reliability (36 tested / 2 pass / 31 unavailable) ---
{
  // Secret validation + endpoint dedup keeps strongest secret form.
  assert.equal(validProxySecret("11".repeat(16)), true);
  assert.equal(validProxySecret("dd" + "11".repeat(16)), true);
  assert.equal(validProxySecret("not-a-secret"), false);
  assert.equal(validProxySecret("abcd"), false);
  const ee = "ee" + "22".repeat(16) +
    Buffer.from("example.com").toString("hex");
  const dupHtml = [
    `<a href="https://t.me/proxy?server=same.example&port=443&secret=${ee}">ee</a>`,
    `<a href="https://t.me/proxy?server=same.example&port=443&secret=${"33".repeat(16)}">plain newer</a>`,
    `<a href="https://t.me/proxy?server=bad.example&port=443&secret=garbage">bad</a>`,
  ].join("");
  const deduped = extractProxyLinks(dupHtml, "lazzzyturtle");
  assert.equal(deduped.length, 1);
  assert.equal(deduped[0].secretType, "ee");
  // Candidate selection: endpoint dedup + per-host cap + new channels
  // have feedback patterns; lazzzyturtle still dominates.
  for (const ch of ["TelMTProto","ProxyMTProto","iRoProxy","Myporoxy",
      "darkproxy","proxymtprotoir","PinkProxy","proxy_teIegram",
      "webproxy","mtproxy_lists","lazzzyturtle"]) {
    assert.ok(PROXY_CHANNELS.includes(ch), ch);
  }
  assert.equal(feedbackKeyboard("proxy", "TelMTProto")
    .inline_keyboard[0][0].callback_data, "fb:proxy:TelMTProto:ok");
  const hosty = Array.from({ length: 10 }, (_, i) => ({
    channel: "lazzzyturtle", server: "one.example", port: 443 + i,
    secret: "44".repeat(16) }));
  assert.equal(balancedProxyCandidates([hosty], 10).length, 3);

  const mkCand = (n, channel = "lazzzyturtle") =>
    Array.from({ length: n }, (_, i) => ({
      channel, server: `h${channel}${i}.example`, port: 443,
      secret: "55".repeat(16), secretType: "plain", sni: "",
      link: `https://t.me/proxy?server=h${channel}${i}.example&port=443&secret=${"55".repeat(16)}`,
    }));
  const okResults = (n = 3) => ({ status: "finished",
    results: Array.from({ length: n }, () => ({ result: {
      status: "finished", stats: { rcv: 2 }, timings: [{ rtt: 70 }] } })) });
  const failResults = () => ({ status: "finished",
    results: [0, 1, 2].map(() => ({ result: {
      status: "finished", stats: { rcv: 0 }, timings: [] } })) });

  // Budget: 90 all-failing candidates never exceed the unauth
  // per-refresh cap, and every measurement asks for 2 probes
  // (2-probe first pass; winners get a 2-probe retest).
  {
    let posts = 0; const limits = [];
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") {
        posts += 1;
        const body = JSON.parse(options.body);
        limits.push(body.locations[0].limit);
        assert.equal(options.headers.authorization, undefined);
        return { ok: true, status: 201,
          json: async () => ({ id: "m", probesCount: 3 }) };
      }
      return { ok: true, status: 200, json: async () => failResults() };
    };
    const r = await testProxiesFromIran(mkCand(90), fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.ok(r.spent <= PROXY_BUDGET_UNAUTH, `spent ${r.spent}`);
    assert.equal(r.spent, posts * 2);
    assert.ok(limits.every((x) => x === 2));
    assert.ok(r.tested <= 96, `tested ${r.tested}`);
    assert.equal(r.passing, 0);
    assert.equal(r.unavailable, 0);
  }
  // Eyeball pool dry (probesCount 0) -> scope switch to any-IR,
  // proxies still confirmed instead of 31 unavailable.
  {
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") {
        const body = JSON.parse(options.body);
        const eyeball = Boolean(body.locations[0].tags);
        return { ok: true, status: 201, json: async () => ({
          id: "m", probesCount: eyeball ? 0 : 3 }) };
      }
      return { ok: true, status: 200, json: async () => okResults() };
    };
    const r = await testProxiesFromIran(mkCand(30), fetchFn,
      { pollMs: 0, staggerMs: 0, token: "test-token" });
    assert.equal(r.scope, "any");
    assert.equal(r.diagnostics.no_probes, 3); // one eyeball wave
    assert.ok(r.selected.length >= 10, `selected ${r.selected.length}`);
    assert.equal(r.unavailable, 0);
    assert.ok(r.spent <= 300);
  }
  // Poll 429 does not discard the measurement; token header sent.
  {
    let polls = 0; let sawAuth = false;
    const fetchFn = async (url, options = {}) => {
      if (options.headers?.authorization) sawAuth = true;
      if (options.method === "POST") {
        return { ok: true, status: 201,
          json: async () => ({ id: "m", probesCount: 2 }) };
      }
      polls += 1;
      if (polls % 2 === 1) return { ok: false, status: 429,
        json: async () => ({}) };
      return { ok: true, status: 200, json: async () => okResults(2) };
    };
    const r = await testProxiesFromIran(mkCand(12), fetchFn,
      { pollMs: 0, staggerMs: 0, token: "test-token" });
    assert.equal(sawAuth, true);
    assert.ok(r.selected.length >= 10);
    assert.equal(r.unavailable, 0);
  }
  // Create 429 is terminal and reported, budget not burned further.
  {
    let posts = 0;
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        return { ok: false, status: 429, json: async () => ({}) }; }
      return { ok: true, status: 200, json: async () => okResults() };
    };
    const r = await testProxiesFromIran(mkCand(30), fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.equal(r.rateLimited, true);
    assert.ok(posts <= 3, `posts ${posts}`); // one wave of 3
  }
  // Duplicate endpoints in the candidate list probe only once.
  {
    let posts = 0;
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        return { ok: true, status: 201,
          json: async () => ({ id: "m", probesCount: 3 }) }; }
      return { ok: true, status: 200, json: async () => okResults() };
    };
    const dup = Array.from({ length: 12 }, () => mkCand(1)[0]);
    const r = await testProxiesFromIran(dup, fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.equal(r.tested, 1);
    assert.ok(posts <= 2);
  }
  // Never shrink: fresh 2 + previous 10 (20h) -> 10 with 8 carried;
  // empty fresh stays empty; ancient previous does not pad.
  {
    const item = (i) => ({ channel: "lazzzyturtle",
      link: `https://t.me/proxy?server=p${i}.example&port=443&secret=${"66".repeat(16)}`,
      tcp: { ok: 2, tested: 3, latency: 50 } });
    const prev = { generated_at: new Date(Date.now() - 20 * 3600e3).toISOString(),
      items: Array.from({ length: 10 }, (_, i) => item(i)) };
    const fresh = { generated_at: new Date().toISOString(),
      items: [item(100), item(101)] };
    const merged = mergeProxyPayloads(fresh, prev);
    assert.equal(merged.items.length, 12);
    assert.equal(merged.fresh_count, 2);
    assert.equal(merged.carried_count, 10);
    assert.equal(merged.items[2].carried, true);
    assert.match(formatProxyMessages(merged).join("\n"), /carried|لیست قبلی/);
    assert.equal(mergeProxyPayloads({ items: [] }, prev).items.length, 0);
    const ancient = { ...prev,
      generated_at: new Date(Date.now() - 72 * 3600e3).toISOString() };
    assert.equal(mergeProxyPayloads(fresh, ancient).items.length, 2);
    // DO atomic backstop: thinner PUT merges, missing generated_at
    // on the stored list still cannot shrink it.
    const storage = new Map([["latest",
      { items: prev.items }]]);
    const store = new ProxyStore({ storage: {
      get: async (k) => storage.get(k),
      put: async (k, v) => storage.set(k, v) } });
    const res = await store.fetch(new Request("https://x/latest", {
      method: "PUT", body: JSON.stringify(fresh) }));
    const body = await res.json();
    assert.equal(body.count, 12);
    assert.equal(body.carried_count, 10);
    assert.equal(storage.get("latest").items.length, 12);
    const res2 = await store.fetch(new Request("https://x/latest", {
      method: "PUT", body: JSON.stringify({ items: [] }) }));
    assert.equal((await res2.json()).kept_previous, true);
    assert.equal(storage.get("latest").items.length, 12);
  }
}
console.log("qa3 proxy quantity/reliability tests passed");

// --- Probe economy: live 2026-12-27 10:01Z (140 candidates,
// 64 tested, 0 passing, 64 unavailable, 210/210 spent, reserve 0) ---
{
  const mkCand = (n, channel = "lazzzyturtle") =>
    Array.from({ length: n }, (_, i) => ({
      channel, server: `h${i}.example`, port: 443,
      secret: "55".repeat(16), secretType: "plain", sni: "",
      link: `https://t.me/proxy?server=h${i}.example&port=443&secret=${"55".repeat(16)}`,
    }));
  const ok2 = { status: "finished", results: [0, 1].map(() => ({
    result: { status: "finished", stats: { rcv: 2 },
              timings: [{ rtt: 70 }] } })) };

  // Both pools dry: eyeball wave -> any-scope double canary ->
  // abort (18 any-scope attempts; live 2026-12-30 the old
  // 9-attempt abort spent only 18/150 while the served list
  // stayed at 4 for 11h, wasting the hourly budget), still
  // preserving most of the budget instead of testing 64
  // candidates and spending 210/210.
  {
    let posts = 0;
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        return { ok: true, status: 201,
          json: async () => ({ id: "m", probesCount: 0 }) }; }
      return { ok: true, status: 200, json: async () => ok2 };
    };
    const r = await testProxiesFromIran(mkCand(140), fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.equal(r.aborted, true);
    assert.equal(r.scope, "any");
    assert.equal(r.tested, 15);
    assert.equal(r.passing, 0);
    assert.equal(r.unavailable, 15);
    assert.equal(posts, 18); // 18-attempt double canary in total
    assert.equal(r.spent, 36);
    assert.equal(r.budget, PROXY_BUDGET_UNAUTH);
    assert.equal(r.diagnostics.early_abort, 1);
    assert.equal(r.diagnostics.scope_switched, 1);
    assert.equal(r.diagnostics.no_probes, 18);
    assert.equal(r.diagnostics.probe_attempts, 18);
    assert.equal(r.diagnostics.unavailable_attempts, 18);
  }
  // Mostly-dry any pool with one pass: the pool is intermittent,
  // not dead, so it gets the double canary (18 any-scope
  // attempts) before aborting; the pass is kept and no
  // retest/TLS budget is burned on it. Live 2026-12-29 15:01Z
  // aborted at 14 attempts / 28 of 150 spent with 1 pass and
  // the list shrank 10 -> 4 as carried items expired.
  {
    let posts = 0;
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        const body = JSON.parse(options.body);
        const eyeball = Boolean(body.locations[0].tags);
        const alive = !eyeball && body.target === "h0.example";
        return { ok: true, status: 201, json: async () => ({
          id: "m", probesCount: alive ? 2 : 0 }) }; }
      return { ok: true, status: 200, json: async () => ok2 };
    };
    const r = await testProxiesFromIran(mkCand(60), fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.equal(r.aborted, true);
    assert.equal(r.passing, 1);
    assert.equal(r.selected.length, 1);
    assert.equal(r.selected[0].tcp2, null); // retest skipped
    assert.equal(posts, 21); // 3 eyeball + 18 any-scope canary
    assert.equal(r.spent, 42);
  }
  // Starved served list (<10): canary doubles again to 36
  // attempts. Live 2026-12-30 15:01Z the 18-attempt canary
  // spent only 46/150, found 1 fresh pass, and the list still
  // shrank 4 -> 2 as carried items expired.
  {
    let posts = 0;
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        return { ok: true, status: 201,
          json: async () => ({ id: "m", probesCount: 0 }) }; }
      return { ok: true, status: 200, json: async () => ok2 };
    };
    const r = await testProxiesFromIran(mkCand(140), fetchFn,
      { pollMs: 0, staggerMs: 0,
        previous: { items: [{}, {}] } });
    assert.equal(r.aborted, true);
    assert.equal(posts, 36);
    assert.equal(r.spent, 72);
    assert.equal(r.diagnostics.probe_attempts, 36);
  }
  // Borderline 1/2 first pass: confirmed once (combined 3/4)
  // when the list is short, capped, and not retested again.
  {
    let posts = 0; const seen = new Map();
    const mixed = { status: "finished", results: [
      { result: { status: "finished", stats: { rcv: 2 },
                  timings: [{ rtt: 70 }] } },
      { result: { status: "finished", stats: { rcv: 0 },
                  timings: [] } }] };
    const fetchFn = async (url, options = {}) => {
      if (options.method === "POST") { posts += 1;
        const target = JSON.parse(options.body).target;
        const n = (seen.get(target) || 0) + 1;
        seen.set(target, n);
        return { ok: true, status: 201, json: async () => ({
          id: `${target}-${n}`, probesCount: 2 }) }; }
      const n = Number(String(url).split("-").pop());
      return { ok: true, status: 200,
        json: async () => (n === 1 ? mixed : ok2) };
    };
    const r = await testProxiesFromIran(mkCand(12), fetchFn,
      { pollMs: 0, staggerMs: 0 });
    assert.equal(r.aborted, false);
    assert.equal(r.passing, 12);
    assert.equal(r.selected.length, 12);
    assert.equal(posts, 24); // 12 screen + 12 confirm, no retest
    assert.equal(r.spent, 48);
    assert.equal(r.selected[0].tcp.ok, 1);
    assert.equal(r.selected[0].tcp2.ok, 2);
  }
  // Candidate order: previous winners + lazzzyturtle dominate
  // the first waves (was 5 of the first 12, now 9).
  {
    const mk = (channel, n, prefix = "") =>
      Array.from({ length: n }, (_, i) => ({
        channel, server: `${prefix}${channel}${i}.example`,
        port: 443, secret: "55".repeat(16) }));
    const entries = [
      { channel: "__previous",
        items: mk("lazzzyturtle", 10, "prev")
          .map((x) => ({ ...x, previous: true })) },
      ...PROXY_CHANNELS.map((ch) => ({ channel: ch,
                                       items: mk(ch, 40) }))];
    const cand = balancedProxyCandidates(entries, 140);
    const first12 = cand.slice(0, 12);
    assert.ok(first12.filter((c) => c.previous
      || c.channel === "lazzzyturtle").length >= 8);
    assert.equal(cand.slice(0, 24).filter((c) => c.previous).length, 8);
    assert.equal(cand.slice(0, 48).filter((c) => c.previous).length, 10);
  }
  // Reserve seeding: a stored list with no reserve (pre-reserve
  // store / only kept-previous refreshes) seeds the reserve on
  // read, with honest seen_at; ancient lists do not seed.
  {
    const item = (i) => ({ channel: "lazzzyturtle",
      link: `https://t.me/proxy?server=s${i}.example&port=443&secret=${"77".repeat(16)}`,
      tcp: { ok: 2, tested: 2, latency: 50 } });
    const generated = new Date(Date.now() - 2 * 3600e3).toISOString();
    const storage = new Map([["latest", {
      generated_at: generated,
      items: Array.from({ length: 10 }, (_, i) => item(i)) }]]);
    const store = new ProxyStore({ storage: {
      get: async (k) => storage.get(k),
      put: async (k, v) => storage.set(k, v) } });
    const reserve = await (await store.fetch(
      new Request("https://x/reserve"))).json();
    assert.equal(reserve.items.length, 10);
    assert.equal(reserve.items[0].seen_at, generated);
    const status = await (await store.fetch(
      new Request("https://x/status"))).json();
    assert.equal(status.proxy_reserve_count, 10);
    // Kept-previous PUT keeps the seeded reserve; idempotent.
    const put = await store.fetch(new Request("https://x/latest", {
      method: "PUT", body: JSON.stringify({ items: [],
        tested: 6, passing: 0, unavailable: 6,
        probe_spent: 18, probe_budget: 150, probe_aborted: true,
        diagnostics: { early_abort: 1, no_probes: 9 } }) }));
    assert.equal((await put.json()).kept_previous, true);
    assert.equal(storage.get("proxy_reserve").length, 10);
    assert.equal(storage.get("proxy_last_refresh").probe_aborted, true);
    assert.equal(storage.get("proxy_last_refresh").probe_spent, 18);
    const again = await (await store.fetch(
      new Request("https://x/reserve"))).json();
    assert.equal(again.items.length, 10);
    assert.equal(again.items[0].seen_at, generated);
    const oldStorage = new Map([["latest", {
      generated_at: new Date(Date.now() - 8 * 24 * 3600e3).toISOString(),
      items: [item(0)] }]]);
    const oldStore = new ProxyStore({ storage: {
      get: async (k) => oldStorage.get(k),
      put: async (k, v) => oldStorage.set(k, v) } });
    const oldReserve = await (await oldStore.fetch(
      new Request("https://x/reserve"))).json();
    assert.equal(oldReserve.items.length, 0);
  }
  assert.equal(sanitizeProxyAttempt({
    outcome: "kept_previous_empty", probe_aborted: true,
    probe_spent: 18, probe_budget: 150 }).probe_aborted, true);
}
console.log("probe economy tests passed");

// --- configPattern: real pattern from the link, not type guess ---
{
  const vmess = (over) => "vmess://" + Buffer.from(JSON.stringify({
    v: "2", ps: "x", add: "203.0.113.9", port: "443",
    id: "00000000-0000-0000-0000-000000000000", aid: "0", scy: "auto",
    net: "tcp", type: "none", host: "", path: "", tls: "tls", sni: "",
    ...over })).toString("base64");
  // Trojan plain shapes were "unknown" under the old type guess.
  assert.equal(configPattern({ config:
    "trojan://pw@203.0.113.9:8443?security=tls&type=tcp#x" }),
    "plain_ip_no_sni");
  assert.equal(configPattern({ config:
    "trojan://pw@cdn.example.com:443?security=tls&type=tcp&sni=cdn.example.com#x" }),
    "plain_domain_sni");
  assert.equal(configPattern({ config:
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.9:443?security=tls&type=tcp#x" }),
    "plain_ip_no_sni");
  // Borrowed SNI on a bare IP is a lookalike, not plain.
  assert.equal(configPattern({ config:
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.9:443?security=tls&type=tcp&sni=borrowed.example.com#x" }),
    "tls_other");
  assert.equal(configPattern({ config: vmess({}) }), "plain_ip_no_sni");
  assert.equal(configPattern({ config: vmess({ net: "ws" }) }),
    "tls_transport");
  assert.equal(configPattern({ config:
    "vless://00000000-0000-0000-0000-000000000000@cdn.example.com:443?security=reality&type=grpc&sni=www.example.com#x" }),
    "reality_other");
  assert.equal(configPattern({ config: "ss://YWVzLTI1Ni1nY206cHc@203.0.113.9:443#x" }),
    "ss");
  // Scanner-provided pattern wins; VMess plain ranks below
  // VLESS/Trojan plain (mirrors run_scan.pattern_rank).
  assert.equal(configPattern({ pattern: "plain_domain_sni",
    config: "ss://YWVzLTI1Ni1nY206cHc@203.0.113.9:443#x" }),
    "plain_domain_sni");
  assert.equal(patternRank({ config: vmess({}) }, "plain_ip_no_sni"), 1.5);
  assert.equal(patternRank({ config:
    "trojan://pw@203.0.113.9:8443?security=tls&type=tcp#x" },
    "plain_ip_no_sni"), 1);

  // Catalog batch order: pattern rank first, alive second, so SS
  // alive targets come before Reality alive and VMess plain
  // after Trojan plain.
  const catalog = { generated_at: "2026-12-27T06:50:45Z",
    countries: { DE: { code: "DE", name_fa: "آلمان", flag: "🇩🇪",
      count: 4, alive_count: 4,
      links: [
        "vless://00000000-0000-0000-0000-000000000000@reality.example.com:443?security=reality&type=tcp&sni=www.example.com#r",
        "ss://YWVzLTI1Ni1nY206cHc@45.33.32.10:443#s",
        vmess({ add: "45.33.32.11" }),
        "trojan://pw@45.33.32.12:8443?security=tls&type=tcp#t",
      ].join("\n"),
      flags: "2222", types: "1705" } } };
  const targets = extractCatalogTestTargets(catalog);
  assert.deepEqual(targets.map((t) => t.pattern),
    ["plain_ip_no_sni", "plain_ip_no_sni", "ss", "reality_tcp"]);
  assert.equal(targets[0].host, "45.33.32.12"); // trojan before vmess
  assert.ok(!JSON.stringify(targets).includes("://"));
}
console.log("configPattern tests passed");

// --- personal-test quality scoring (false-positive fix) ---
{
  // Fast rejects are failures, not fast passes.
  assert.equal(classifyProbeSample(true, 30, false), "tls");
  assert.equal(classifyProbeSample(false, 30, false), "fast_reject");
  assert.equal(classifyProbeSample(false, 59, false), "fast_reject");
  assert.equal(classifyProbeSample(false, 150, false), "answered");
  assert.equal(classifyProbeSample(false, 1700, false), "slow_reject");
  assert.equal(classifyProbeSample(false, 1800, true), "timeout");

  const plainTls = scoreProbeSamples("plain_domain_sni",
    [{ kind: "tls", ms: 420 },
     { kind: "tls", ms: 350, warm: true },
     { kind: "tls", ms: 370, warm: true }], true);
  const plainIp = scoreProbeSamples("plain_ip_no_sni",
    [{ kind: "answered", ms: 260 },
     { kind: "answered", ms: 200, warm: true },
     { kind: "answered", ms: 210, warm: true }], true);
  const ssFast = scoreProbeSamples("ss",
    [{ kind: "answered", ms: 180 },
     { kind: "answered", ms: 150, warm: true }], false);
  const realityFast = scoreProbeSamples("reality_tcp",
    [{ kind: "answered", ms: 140 },
     { kind: "answered", ms: 120, warm: true }], false);
  // A slower real TLS handshake outranks faster SS/Reality
  // rejects; plain-IP answered sits between them.
  assert.ok(plainTls.score < plainIp.score);
  assert.ok(plainIp.score < ssFast.score);
  assert.ok(ssFast.score < realityFast.score);
  assert.equal(plainTls.ms, 360); // warm median, cold DNS excluded
  // Single answered sample never passes; majority loss fails
  // even with one fast TLS sample (no survivor-median).
  assert.equal(scoreProbeSamples("ss",
    [{ kind: "answered", ms: 150 }], false).pass, false);
  assert.equal(scoreProbeSamples("plain_domain_sni",
    [{ kind: "tls", ms: 200 }, { kind: "timeout", ms: 1800 },
     { kind: "timeout", ms: 1800 }], true).pass, false);
  // Jitter penalises an otherwise identical target.
  const steady = scoreProbeSamples("plain_domain_sni",
    [{ kind: "tls", ms: 300, warm: true },
     { kind: "tls", ms: 310, warm: true }], true);
  const jittery = scoreProbeSamples("plain_domain_sni",
    [{ kind: "tls", ms: 200, warm: true },
     { kind: "tls", ms: 600, warm: true }], true);
  assert.ok(jittery.score > steady.score);
  // Server summary recompute: implausible passes rejected.
  assert.equal(scoreProbeSummary("ss",
    { evidence: "answered", ms: 20, successes: 1 }).pass, false);
  assert.equal(scoreProbeSummary("plain_domain_sni",
    { evidence: "tls", ms: 1, successes: 3 }).pass, false);
  assert.equal(storedScore({ ms: 20 }), 920); // legacy demotion
  assert.equal(storedScore({ ms: 20, score: 400 }), 400);

  // Page embeds the same scoring source and parses as JS.
  const page = testPageHtml();
  assert.match(page, /function classifyProbeSample/);
  assert.match(page, /function scoreProbeSamples/);
  assert.match(page, /slice\(0,60\)/); // refine top 60, verified-capable first
  assert.match(page, /failedChunks/); // save retry, not silent drop
  assert.doesNotMatch(page, /outcome=ms</);
  const script = page.slice(page.lastIndexOf("<script>") + 8,
    page.lastIndexOf("</script>"));
  new Function(script); // throws on syntax error

  // Untestable targets excluded: UDP + browser-blocked ports.
  assert.equal(isBrowserTestable(
    { config: "hysteria2://x@h.example.com:443" }, 443), false);
  assert.equal(isBrowserTestable(
    { config: "vless://x@h.example.com:25" }, 25), false);
  assert.equal(isBrowserTestable(
    { config: "vless://x@h.example.com:443" }, 443), true);
  const catalog = { generated_at: "g", countries: { DE: {
    code: "DE", name_fa: "x", flag: "", count: 3, alive_count: 1,
    links: [
      "vless://00000000-0000-0000-0000-000000000000@reality.example.com:443?security=reality&type=tcp&sni=www.example.com#r",
      "vless://00000000-0000-0000-0000-000000000000@plain.example.com:443?security=tls&type=tcp&sni=plain.example.com#p",
      "hysteria2://pw@hy.example.com:443#h",
    ].join("\n"), flags: "200", types: "109" } } };
  const targets = extractCatalogTestTargets(catalog);
  // Untested plain before scanner-alive Reality; hy2 excluded.
  assert.deepEqual(targets.map((t) => t.pattern),
    ["plain_domain_sni", "reality_tcp"]);
  // Per-host cap: 6 ports on one host -> 4 targets.
  const manyPorts = { countries: { DE: { code: "DE", name_fa: "x",
    flag: "", count: 6,
    links: [443, 8443, 2053, 2083, 2087, 2096].map((port) =>
      `vless://00000000-0000-0000-0000-000000000000@same.example.com:${port}?security=tls&type=tcp&sni=same.example.com#${port}`)
      .join("\n"), flags: "000000", types: "000000" } } };
  assert.equal(extractCatalogTestTargets(manyPorts).length, 4);

  // My-top50 sorts by quality score, not raw ms.
  const msgs = formatMyTop50Messages([
    { item: { config: "vless://a@fast-reject.example.com:443",
        display_name: "fast-reject", alive: true },
      ms: 20, score: 900, evidence: "answered" },
    { item: { config: "vless://b@tls.example.com:443",
        display_name: "real-tls", alive: true },
      ms: 300, score: 350, evidence: "tls" },
  ]);
  assert.ok(msgs[1].indexOf("real-tls") < msgs[1].indexOf("fast-reject"));
  assert.match(msgs[1], /TLS کامل/);

  // Store: legacy demoted, fail demotes then deletes, refined
  // failure deletes immediately, latest pass replaces score.
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v) } });
  const uh = "c".repeat(64);
  const cfg = (h) =>
    `vless://00000000-0000-0000-0000-000000000000@${h}:443#x`;
  storage.set(`user:${uh}`, { updated_at: new Date().toISOString(),
    top: [{ id: "legacy", ms: 20, ts: Date.now(), config: cfg("l.example.com") }] });
  const send = (reports) => store.fetch(new Request(
    "https://x/browser-report", { method: "POST",
      body: JSON.stringify({ asn: "1", user_hash: uh, reports }) }));
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "ok", ms: 300, evidence: "tls", successes: 3,
    refined: true, config: cfg("g.example.com") }]);
  assert.deepEqual(storage.get(`user:${uh}`).top.map((t) => t.id),
    ["good", "legacy"]); // 20ms legacy no longer tops the list
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "timeout", ms: 1800 }]);
  let top = storage.get(`user:${uh}`).top;
  assert.equal(top.find((t) => t.id === "good").fails, 1);
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "timeout", ms: 1800 }]);
  assert.ok(!storage.get(`user:${uh}`).top.some((t) => t.id === "good"));
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "ok", ms: 300, evidence: "tls", successes: 3,
    refined: true, config: cfg("g.example.com") }]);
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "unstable", ms: 200, refined: true }]);
  assert.ok(!storage.get(`user:${uh}`).top.some((t) => t.id === "good"));
  // Single answered "ok" is downgraded in the store, not saved.
  await send([{ id: "weak", pattern: "ss", outcome: "ok", ms: 30,
    evidence: "answered", successes: 1, config: cfg("w.example.com") }]);
  assert.ok(!storage.get(`user:${uh}`).top.some((t) => t.id === "weak"));

  // Report endpoint: true pattern from catalog ref overrides a
  // client-claimed plain pattern (penalty cannot be dodged).
  const catalog2 = { generated_at: "g", countries: { DE: {
    code: "DE", name_fa: "x", flag: "", count: 1, alive_count: 0,
    links: "vless://00000000-0000-0000-0000-000000000000@reality.example.com:443?security=reality&type=tcp&sni=www.example.com#r",
    flags: "0", types: "1" } } };
  const target = extractCatalogTestTargets(catalog2)[0];
  const storage3 = new Map();
  const store3 = new ProxyStore({ storage: {
    get: async (k) => storage3.get(k),
    put: async (k, v) => storage3.set(k, v) } });
  const envR = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "wh",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store3.fetch(new Request(url, options)) }) } };
  const uhR = await hashUserId(7, "wh");
  const tokR = await testSessionToken(envR, uhR,
    Math.floor(Date.now() / 1000) + 3600);
  const reqR = new Request("https://x/api/test-report", {
    method: "POST", body: JSON.stringify({ token: tokR, reports: [
      { id: target.id, ref: target.ref, pattern: "plain_domain_sni",
        outcome: "ok", ms: 120, evidence: "answered", successes: 2 }] }) });
  reqR.cf = { country: "IR", asn: 1 };
  const dataR = await (await handleTestReport(reqR, envR,
    async () => new Response(JSON.stringify(catalog2),
      { status: 200 }))).json();
  assert.equal(dataR.passed[0].pattern, "reality_tcp");
  assert.ok(dataR.passed[0].score > 700); // answered+reality penalties
}
console.log("personal-test quality scoring tests passed");

// --- Proxy attempt diagnostics / reserve / ordering audit ---
{
  // Sanitizer: aggregate only, no links/secrets/hosts survive.
  const att = sanitizeProxyAttempt({
    at: new Date().toISOString(), outcome: "kept_previous_empty",
    tested: 36, passing: 0, unavailable: 31,
    diagnostics: { no_probes: 20, rate_limited: 1, "evil key": 5 },
    channel_counts: { lazzzyturtle: 40, notachannel: 9 },
    channel_fetch: { lazzzyturtle: { count: 40, pages_ok: 8,
      http_errors: 0, fetch_errors: 0, empty_pages: 0 } },
    link: "https://t.me/proxy?server=x&secret=abc", error: "x y" });
  assert.equal(att.diagnostics.no_probes, 20);
  assert.equal(att.diagnostics["evil key"], undefined);
  assert.equal(att.channel_counts.notachannel, undefined);
  assert.equal(att.error, null);
  assert.ok(!JSON.stringify(att).includes("secret"));
  assert.ok(PROXY_LIST_SOURCES.length >= 4);
  assert.ok(PROXY_CHANNELS.includes("mtproxy_lists"));

  // Reserve recovery: previous shrank to 2, reserve (<=48h) has
  // 10, fresh 2 -> served list back to 10, fresh first.
  const item = (i, extra = {}) => ({ channel: "lazzzyturtle",
    link: `https://t.me/proxy?server=r${i}.example&port=443&secret=${"88".repeat(16)}`,
    tcp: { ok: 2, tested: 3, latency: 50 }, ...extra });
  const prev2 = { generated_at: new Date().toISOString(),
    items: [item(0), item(1)] };
  const reserve = Array.from({ length: 10 }, (_, i) =>
    item(i, { seen_at: new Date(Date.now() - 3600e3).toISOString() }));
  const merged = mergeProxyPayloads(
    { generated_at: new Date().toISOString(),
      items: [item(100), item(101)] }, prev2, Date.now(), reserve);
  assert.equal(merged.items.length, 12);
  assert.equal(merged.fresh_count, 2);
  assert.equal(merged.carried_count, 10);
  assert.ok(!("seen_at" in merged.items[2]));

  // DO: empty refresh keeps list AND records diagnostics;
  // skipped attempt does not mask last refresh; reserve stored.
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v) } });
  const envS = { PROXY_STORE: { idFromName: () => "id",
    get: () => ({ fetch: (url, options = {}) =>
      store.fetch(new Request(url, options)) }) } };
  await store.fetch(new Request("https://x/latest", { method: "PUT",
    body: JSON.stringify({ generated_at: new Date().toISOString(),
      items: [item(0), item(1)], tested: 10, passing: 2,
      unavailable: 3, diagnostics: { no_probes: 3 },
      channel_counts: { lazzzyturtle: 12 } }) }));
  assert.equal(storage.get("proxy_reserve").length, 2);
  assert.equal(storage.get("proxy_last_refresh").outcome, "stored");
  // Empty fresh via scheduled handler (channels post nothing):
  const emptyFetch = async (url) => String(url).includes("t.me/s/")
    || String(url).includes("telegram.me/s/")
    ? { ok: true, status: 200, text: async () => "<div class=tgme_></div>",
        json: async () => ({}) }
    : { ok: true, status: 200, json: async () => ({ ok: true }) };
  const sched = await handleScheduled(envS, emptyFetch, { force: true });
  assert.equal(sched.kept_previous, true);
  assert.equal(sched.attempt.outcome, "kept_previous_empty");
  assert.equal(sched.attempt.candidates, 2); // reserve re-probed
  let status = await (await store.fetch(
    new Request("https://x/status"))).json();
  assert.equal(status.proxy_count, 2);
  assert.equal(status.proxy_last_refresh.outcome,
    "kept_previous_empty");
  assert.equal(status.proxy_last_refresh.channel_fetch
    .lazzzyturtle.pages_ok, 1);
  assert.equal(status.proxy_reserve_count, 2);
  const pub = publicStatus(status);
  assert.equal(pub.proxy_last_refresh.outcome, "kept_previous_empty");
  assert.ok(!JSON.stringify(pub).includes("secret"));
  assert.match(formatStatusMessage(null, status),
    /آخرین تلاش پروکسی/);
  // Error path records too (fetch throws on channel pages is
  // handled per-channel; force an error via a throwing store
  // read is not possible, so check store_failed: no DO binding).
  const noStore = await handleScheduled({}, emptyFetch,
    { force: true });
  assert.equal(noStore.attempt.outcome, "store_failed");
  assert.equal(noStore.ok, false);

  // Catalog ordering: alive plain > alive other > TCP plain >
  // untested plain; empty-links country has 0 available.
  const ordered = sortCatalogItems([
    { config: "a", type: "plain" },
    { config: "b", type: "plain", tcp_only: true },
    { config: "c", type: "reality", alive: true },
    { config: "d", type: "plain", alive: true },
  ]).map((i) => i.config);
  assert.deepEqual(ordered, ["d", "c", "b", "a"]);
  assert.equal(countryAvailable(
    { count: 500, alive_count: 9, links: "", flags: "", types: "" },
    "AG").count, 0);
  const kb = countryKeyboard({ countries: {
    AG: { code: "AG", name_fa: "AG", flag: "", count: 500,
          links: "", flags: "", types: "" },
    DE: { code: "DE", name_fa: "DE", flag: "", count: 500,
          alive_count: 9, links: "vless://x", flags: "2",
          types: "0" } } });
  const flat = kb.inline_keyboard.flat();
  assert.equal(flat.length, 1);
  assert.match(flat[0].text, /DE \(1 ✅1\)/);

  // Ping vs speed labels; catalog row omits unknown metrics.
  const entry = formatConfigEntry({ display_name: "x", alive: true,
    latency_ms: 90, speed_mbps: 5, config: "vless://x" }, 0, 55);
  assert.match(entry, /پینگ اسکنر 90ms/);
  assert.match(entry, /سرعت دانلود \(تست کوتاه\) 5\.00 Mbps/);
  const catalogEntry = formatConfigEntry({ display_name: "y",
    catalog: true, config: "vless://y" }, 0);
  assert.doesNotMatch(catalogEntry, /\?ms|سرعت دانلود نامشخص/);
}
console.log("proxy diagnostics/reserve/ordering tests passed");

// --- QA round 2: ranking/catalog/report-idempotency/proxy-carry ---
{
  const cfg = (h) =>
    `vless://00000000-0000-0000-0000-000000000000@${h}:443?security=tls&type=tcp&sni=${h}#x`;

  // qualityBand fallback mirrors run_scan.quality_band.
  assert.equal(qualityBand({ usability_status: "ok",
    youtube_ok: false, https_ok: true, sustained_mbps: 10 }), 1);
  assert.equal(qualityBand({ usability_status: "ok",
    youtube_ok: false, https_ok: false, sustained_mbps: 10 }), 3);
  assert.equal(qualityBand({ speed_mbps: 0.5,
    speed_status: "ok" }), 3);
  assert.equal(qualityBand({ speed_status: "failed" }), 3);
  assert.equal(qualityBand({ usability_status: "failed",
    sustained_mbps: 20 }), 3);
  assert.equal(qualityBand({ speed_mbps: 6,
    speed_status: "ok" }), 2);

  // Top50: plain tier first; inside it YouTube-verified before
  // non-YouTube (user's YouTube failure), then scanner score;
  // a band-0 Reality does not head decent plain.
  const pool = [
    { id: "tg-slow", config: cfg("a.example.com"), alive: true,
      pattern: "plain_domain_sni", source: "TG:x", speed_mbps: 2.1,
      youtube_ok: true, quality_band: 1,
      recommendation_tier: 0, quality_score: 10 },
    { id: "fast", config: cfg("b.example.com"), alive: true,
      pattern: "plain_domain_sni", source: "list", speed_mbps: 50,
      youtube_ok: true, quality_band: 1,
      recommendation_tier: 0, quality_score: 90 },
    { id: "reality-band0", config: cfg("c.example.com"),
      alive: true, pattern: "reality_tcp", source: "list",
      speed_mbps: 20, youtube_ok: true, https_ok: false,
      quality_band: 0, recommendation_tier: 4, quality_score: 50 },
    { id: "plain-decent", config: cfg("d.example.com"),
      alive: true, pattern: "plain_domain_sni", source: "list",
      speed_mbps: 6, quality_band: 2,
      recommendation_tier: 0, quality_score: 40 },
  ];
  assert.deepEqual(sortTop50Items(pool).map((i) => i.id),
    ["fast", "tg-slow", "plain-decent", "reality-band0"]);
  // Fallback tier derivation (old payload, no tier/score):
  // proven-strong non-plain rises to 1.75, weak sinks to 9.
  assert.equal(recommendationTier({ pattern: "reality_tcp",
    usability_status: "ok", youtube_ok: true, https_ok: true,
    sustained_mbps: 9 }), 1.75);
  assert.equal(recommendationTier({ pattern: "plain_domain_sni",
    speed_mbps: 0.5, speed_status: "ok" }), 9);

  // Catalog qualities survive parsing; proven-weak alive plain
  // from the largest country tails the alive tier in Worker
  // subs/lists, matching the GitHub subs ordering.
  const de = { code: "DE", name_fa: "DE", flag: "", count: 2,
    links: [cfg("weak.example.com"), cfg("tcp.example.com")]
      .join("\n"), flags: "21", types: "00", qualities: "39" };
  const fr = { code: "FR", name_fa: "FR", flag: "", count: 2,
    links: [cfg("strong.example.com"), cfg("real.example.com")]
      .join("\n"), flags: "22", types: "01", qualities: "00" };
  const all = [...catalogEntryItems(de, "DE"),
               ...catalogEntryItems(fr, "FR")];
  assert.equal(all[0].quality_band, 3);
  assert.deepEqual(sortCatalogItems(all).map(
    (i) => i.config.match(/@([^:]+)/)[1]),
    ["strong.example.com", "real.example.com",
     "weak.example.com", "tcp.example.com"]);
  // Personal-test targets: weak alive plain below untested plain
  // of the same pattern.
  const targets = extractCatalogTestTargets({ countries: {
    DE: { code: "DE", name_fa: "DE", flag: "", count: 2,
      links: [cfg("weak2.example.com"), cfg("fresh.example.com")]
        .join("\n"), flags: "20", types: "00", qualities: "39" },
  } });
  assert.equal(targets[0].host, "fresh.example.com");
  assert.equal(targets[1].host, "weak2.example.com");

  // Test page: failed phase-1 chunks retry BEFORE phase 2 (a
  // later retry would resurrect refined-demoted targets), and
  // every chunk carries a stable report_id for store dedupe.
  const page = testPageHtml();
  assert.match(page, /report_id:reportId/);
  assert.ok(page.indexOf("await retryFailedChunks();")
    < page.indexOf("Phase 2: re-probe"));

  // Store idempotency: the same report_id applied twice (lost
  // response + page retry) must not double-count aggregates or
  // demote a pass twice into deletion.
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v) } });
  const uh = "d".repeat(64);
  const send = (reports, report_id) => store.fetch(new Request(
    "https://x/browser-report", { method: "POST",
      body: JSON.stringify({ asn: "1", user_hash: uh,
        report_id, reports }) }));
  await send([{ id: "good", pattern: "plain_domain_sni",
    outcome: "ok", ms: 300, evidence: "tls", successes: 3,
    refined: true, config: cfg("g.example.com") }], "chunk-0001");
  const failChunk = [{ id: "good", pattern: "plain_domain_sni",
    outcome: "timeout", ms: 1800 }];
  await send(failChunk, "chunk-0002");
  const dup = await (await send(failChunk, "chunk-0002")).json();
  assert.equal(dup.duplicate, true);
  const top = storage.get(`user:${uh}`).top;
  assert.equal(top.find((t) => t.id === "good").fails, 1);
  assert.equal(storage.get(`user:${uh}`).tested, 2);
  const agg = storage.get("browser_agg")["plain_domain_sni|1"];
  assert.equal(agg.n, 2);

  // Proxy carry expiry: confirmed_at is the 48h clock, not the
  // merged payload's generated_at (which every merge refreshes,
  // so carried proxies used to live forever).
  const item = (i, extra = {}) => ({ channel: "lazzzyturtle",
    link: `https://t.me/proxy?server=r${i}.example&port=443&secret=${"88".repeat(16)}`,
    tcp: { ok: 2, tested: 3, latency: 50 }, ...extra });
  const now = Date.now();
  const stalePrev = { generated_at: new Date(now).toISOString(),
    items: [item(1, { carried: true,
      confirmed_at: new Date(now - 49 * 3600e3).toISOString() }),
      item(2, { carried: true,
        confirmed_at: new Date(now - 47 * 3600e3).toISOString() })] };
  const merged = mergeProxyPayloads(
    { generated_at: new Date(now).toISOString(),
      items: [item(100)] }, stalePrev, now, []);
  assert.deepEqual(merged.items.map((p) => p.link.match(/server=([^&]+)/)[1]),
    ["r100.example", "r2.example"]);
  assert.equal(merged.fresh_count, 1);
  assert.equal(merged.carried_count, 1);
  assert.equal(merged.items[1].confirmed_at,
    stalePrev.items[1].confirmed_at);
  // Double merge (refresh + DO) does not recount carried as
  // fresh or reset their clock.
  const remerged = mergeProxyPayloads(merged, stalePrev, now, []);
  assert.equal(remerged.fresh_count, 1);
  assert.equal(remerged.carried_count, 1);
  assert.equal(remerged.items[1].confirmed_at,
    stalePrev.items[1].confirmed_at);

  // docs/test.html is a redirect stub to the Worker page, not a
  // stale copy of the probe logic; token/hash are forwarded and
  // the CORS note is kept.
  const stub = readFileSync(
    new URL("../docs/test.html", import.meta.url), "utf8");
  assert.match(stub,
    /iran-config-scanner-bot\.annalisa81h\.workers\.dev\/test/);
  assert.match(stub, /location\.search \+ location\.hash/);
  assert.match(stub, /Access-Control-Allow-Origin/);
  assert.doesNotMatch(stub, /probeOnce|fast_reject|fetch\(/);
}
console.log("qa round2 ranking/catalog/report/proxy tests passed");

// Round-3: ~99Mbps payload-saturation artifacts are clamped to
// the sanity cap and labelled ">=", including legacy payloads
// that still carry the raw capped value.
{
  assert.equal(MAX_REPORTED_MBPS, 50);
  assert.equal(effectiveSpeed({ sustained_mbps: 99.4 }), 50);
  assert.equal(effectiveSpeed({ speed_mbps: 99.4 }), 50);
  assert.equal(effectiveSpeed({ sustained_mbps: 12.5 }), 12.5);
  assert.equal(speedIsCapped({ sustained_mbps: 99.4 }), true);
  assert.equal(speedIsCapped({ sustained_mbps: 50,
    sustained_capped: true }), true);
  assert.equal(speedIsCapped({ sustained_mbps: 12.5 }), false);
  const entry = formatConfigEntry({
    display_name: "fast", alive: true, latency_ms: 100,
    sustained_mbps: 99.4, youtube_ok: true,
    usability_status: "ok",
    config: "vless://u@fast.example.com:443#fast" }, 1);
  assert.match(entry, /≥50\.00 Mbps/);
  assert.doesNotMatch(entry, /99\.40/);
}
console.log("round3 speed cap tests passed");

// Round-3: implicit-SNI domain TCP+TLS (no sni= in link) is
// plain_domain_sni in the Worker mirror too; bare IP stays
// plain_ip_no_sni and mismatched SNI stays tls_other.
{
  assert.equal(configPattern({ config:
    "vless://u@node.example.com:443?security=tls&type=tcp#x" }),
    "plain_domain_sni");
  assert.equal(configPattern({ config:
    "trojan://secret@node.example.com:8443?type=tcp#x" }),
    "plain_domain_sni");
  assert.equal(configPattern({ config:
    "vless://u@203.0.113.9:443?security=tls&type=tcp#x" }),
    "plain_ip_no_sni");
  assert.equal(configPattern({ config:
    "vless://u@node.example.com:443?security=tls&type=tcp" +
    "&sni=www.other.example#x" }), "tls_other");
}
console.log("round3 implicit SNI pattern tests passed");

// Round-4: honest speed/ping labels, sub counts that match the
// actual sub lines, catalog-fallback dedup, status counts.
{
  // Capped flag belongs to the shown figure (sustained first).
  assert.equal(speedIsCapped({ sustained_mbps: 5,
    sustained_capped: false, speed_mbps: 50,
    speed_capped: true }), false);
  assert.equal(speedIsCapped({ sustained_mbps: 50,
    sustained_capped: true, speed_mbps: 5 }), true);
  const sustained = formatConfigEntry({ display_name: "s",
    alive: true, latency_ms: 90, sustained_mbps: 5,
    speed_mbps: 50, speed_capped: true, youtube_ok: true,
    usability_status: "ok", config: "vless://s" }, 0);
  assert.match(sustained, /سرعت دانلود پایدار 5\.00 Mbps/);
  assert.doesNotMatch(sustained, /≥/);
  const burst = formatConfigEntry({ display_name: "b",
    alive: true, latency_ms: -1, delay_ms: 320,
    speed_mbps: 42, config: "vless://b" }, 0);
  assert.match(burst, /سرعت دانلود \(تست کوتاه\) 42\.00 Mbps/);
  assert.match(burst, /تأخیر واقعی اسکنر 320ms/);
  assert.doesNotMatch(burst, /-1ms|پینگ اسکنر/);
  const zero = formatConfigEntry({ display_name: "z",
    alive: true, sustained_mbps: 0, youtube_ok: true,
    usability_status: "ok", config: "vless://z" }, 0);
  assert.match(zero, /عملاً صفر/);
  assert.doesNotMatch(zero, /0\.00 Mbps/);

  // Sub line count: dedup + per-server cap, like the GitHub sub.
  const u = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
  const sameServer = [1, 2, 3, 4].map((n) => ({ config:
    `vless://${u(n)}@same.example.com:443?security=tls&type=tcp&sni=same.example.com#x${n}` }));
  assert.equal(subscriptionLineCount(sameServer), 2);
  assert.equal(subscriptionLineCount(
    [...sameServer, sameServer[0],
     { config: "vless://broken" }]), 2);
  assert.equal(subscriptionLineCount(sameServer, 1), 1);
  const byType = subscriptionCountsByType(
    sameServer.map((it) => ({ ...it, type: "plain" })),
    (it) => it.type);
  assert.deepEqual(byType, { total: 2, byType: { plain: 2 } });

  // Catalog fallback: same config in embedded slice (TCP-only)
  // and alive pool (alive, different name) counts once, alive.
  const cfg = `vless://${u(7)}@de.example.com:443?security=tls&type=tcp&sni=de.example.com`;
  const top10 = { generated_at: "g",
    countries: { DE: { code: "DE", name_fa: "آلمان", flag: "🇩🇪",
      count: 4000, alive_count: 0, links: `${cfg}#آلمان 1`,
      flags: "1", types: "0", qualities: "9" } },
    alive_pool: [{ id: "d1", alive: true, country_code: "DE",
      quality_band: 1, config: `${cfg}#آلمان برتر` }],
    qualified_pool: [], speed_pool: [], items: [] };
  const fetchMock = async (url) => String(url).includes("latest_by_country")
    ? new Response("nf", { status: 404 })
    : new Response(JSON.stringify(top10), { status: 200 });
  const envG = { GITHUB_OWNER: "o4", GITHUB_REPO: "r4",
    GITHUB_TOKEN: "t" };
  const cat = await fetchCatalog(envG, fetchMock);
  assert.equal(cat.total, 1);
  assert.equal(cat.countries.DE.count, 1);
  assert.equal(cat.countries.DE.alive_count, 1);
  assert.equal(cat.countries.DE.items[0].quality_band, 1);
  assert.equal(cat.type_counts.plain, 1);

  // Status separates full-catalog counts from sub counts.
  const status = formatStatusMessage(
    { generated_at: "g", items: [1], catalog_total: 80000,
      catalog_alive_total: 900, type_counts: { plain: 5000 },
      subs: { all: 11000, alive: 180 } }, null);
  assert.match(status, /کاتالوگ کامل: 80000/);
  assert.match(status, /🧩 کاتالوگ کامل: TCP\+TLS ساده: 5000/);
  assert.match(status, /ساب گیت‌هاب: همه 11000، زنده 180/);
}
console.log("round4 sources/ui tests passed");

// --- verified-only personal list + batch resilience ---
{
  const item = { config: "vless://u@de.example.com:443?security=tls&type=tcp&sni=de.example.com#x",
    display_name: "verified-de", alive: true, youtube_ok: true,
    https_ok: true, sustained_mbps: 8, quality_band: 0,
    pattern: "plain_domain_sni" };
  assert.equal(scannerVerified(item), true);
  const good = { item, ms: 320, score: 340, evidence: "tls",
    pattern: "plain_domain_sni", refined: true, successes: 3, loss: 0 };
  assert.equal(isVerifiedPersonal(good, item), true);
  // Browser-only / answered / unrefined / no-YouTube never verified.
  assert.equal(isVerifiedPersonal({ ...good, evidence: "answered" }, item), false);
  assert.equal(isVerifiedPersonal({ ...good, refined: false }, item), false);
  assert.equal(isVerifiedPersonal({ ...good, successes: 1 }, item), false);
  assert.equal(isVerifiedPersonal(good, { ...item, youtube_ok: false }), false);
  assert.equal(isVerifiedPersonal(good, { ...item, alive: false }), false);
  const weak = { item: { ...item, display_name: "weak-fast",
      alive: false, youtube_ok: false, sustained_mbps: null },
    ms: 40, score: 120, evidence: "answered",
    pattern: "ss", refined: true, successes: 3, loss: 0 };
  const layout = myTop50Layout([weak, good]);
  assert.deepEqual(layout.list.map((e) => e.item.display_name),
    ["verified-de", "weak-fast"]); // verified first despite slower ms
  const msgs = formatMyTop50Messages([weak, good]);
  assert.match(msgs[0], /1 کانفیگ تأییدشده/);
  assert.match(msgs.join("\n"), /تأییدنشده‌ها — ممکنه پینگ ندن/);
  assert.ok(msgs.join("\n").indexOf("verified-de")
    < msgs.join("\n").indexOf("weak-fast"));
  // No verified at all: honest header, not a fake top list.
  assert.match(formatMyTop50Messages([weak])[0],
    /هنوز هیچ کانفیگ تأییدشده‌ای نداری/);

  // Page: batch fetch retries, skips a dead batch, resumes, and
  // never prefetches with a short timeout that aborts mid-run
  // (the "signal is aborted" after 100+ tests bug).
  const page = testPageHtml();
  assert.match(page, /fetchBatchRetry/);
  assert.match(page, /attempt<4/);
  assert.match(page, /skippedBatches\+\+;offset\+=150/);
  assert.match(page, /muv2test-progress/);
  assert.doesNotMatch(page, /prefetch/);
  assert.match(page, /تأییدنشده — ممکنه تو v2ray پینگ نده/);
  const script = page.slice(page.lastIndexOf("<script>") + 8,
    page.lastIndexOf("</script>"));
  new Function(script);

  // Simulated long run of the batch loop logic: batch 2 fails
  // all retries -> skipped; later batches still processed and
  // earlier results kept.
  {
    const batches = { 0: ["a", "b"], 150: null, 300: ["c"] };
    const got = []; let offset = 0; let skipped = 0;
    while (offset <= 300) {
      const b = batches[offset];
      if (!b) { skipped++; offset += 150; continue; }
      got.push(...b); offset += 150;
    }
    assert.deepEqual(got, ["a", "b", "c"]);
    assert.equal(skipped, 1);
  }
}
console.log("verified-personal + batch-resilience tests passed");


// --- Admin-only /users registry ---
{
  assert.equal(isAdmin({ OWNER_CHAT_ID: "111" }, 111, 111), true);
  assert.equal(isAdmin({ OWNER_CHAT_ID: "111" }, 222, 222), false);
  assert.equal(isAdmin({}, 111, 111), false); // fail closed
  assert.equal(isAdmin({}, 111, 111, "111"), true);
  assert.match(formatUsersMessages([{ first_name: "A<B>", username: "ab",
    first_seen: "2026-12-28T10:00:00Z", last_seen: "2026-12-28T11:00:00Z",
    count: 3 }]).join("\n"), /A&lt;B&gt;.*@ab/);
  const storage = new Map();
  const store = new ProxyStore({ storage: {
    get: async (k) => storage.get(k),
    put: async (k, v) => storage.set(k, v),
  }});
  const uEnv = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s",
    GITHUB_OWNER: "o", GITHUB_REPO: "r", GITHUB_TOKEN: "t",
    OWNER_CHAT_ID: "111",
    PROXY_STORE: { idFromName: () => "id", get: () => ({
      fetch: (url, options = {}) => store.fetch(new Request(url, options)),
    }) } };
  const sent = [];
  const uFetch = async (url, options = {}) => {
    sent.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  // Friend opens bot -> recorded; friend /users -> denied, no list.
  await handleUpdate({ message: { text: "/start",
    chat: { id: 222, type: "private" },
    from: { id: 222, first_name: "Friend", username: "friend1" } } },
    uEnv, uFetch);
  sent.length = 0;
  const denied = await handleUpdate({ message: { text: "/users",
    chat: { id: 222, type: "private" },
    from: { id: 222, first_name: "Friend", username: "friend1" } } },
    uEnv, uFetch);
  assert.equal(denied.action, "users_denied");
  assert.ok(!sent.some((c) => String(c.options.body || "")
    .includes("friend1")));
  // Admin /users -> list with friend, only to admin chat.
  sent.length = 0;
  const allowed = await handleUpdate({ message: { text: "/users",
    chat: { id: 111, type: "private" },
    from: { id: 111, first_name: "Owner" } } }, uEnv, uFetch);
  assert.equal(allowed.action, "users");
  const bodies = sent.filter((c) => c.url.includes("sendMessage"))
    .map((c) => JSON.parse(c.options.body));
  assert.ok(bodies.length >= 1 && bodies.every((b) => b.chat_id === 111));
  assert.match(bodies.map((b) => b.text).join("\n"), /Friend.*@friend1/);
  // Group /users even from admin: denied (private only).
  const groupDenied = await handleUpdate({ message: { text: "/users",
    chat: { id: -100, type: "supergroup" },
    from: { id: 111, first_name: "Owner" } } }, uEnv, uFetch);
  assert.equal(groupDenied.action, "users_denied");
  // status.json surface never carries the registry.
  const pub = publicStatus2({ proxy_count: 1,
    bot_users: { 222: { username: "friend1" } } });
  assert.equal(JSON.stringify(pub).includes("friend1"), false);
}
console.log("admin /users tests passed");

// 2026-12-29 میلاد changes: all-sub button, linked proxy list,
// revocable + rate-limited personal sub.
{
  assert.deepEqual(
    applySubIndex({ subs: { all: 1, alive: 2 } },
      { all: 73327, alive: 349, all_parts: [2000, 1327] }).subs,
    { all: 73327, alive: 349, all_parts: [2000, 1327] });
  assert.match(formatAllSubMessage({ subs: { all: 12345, alive: 678 } }, {}),
    /ساب همه کانفیگ‌ها[\s\S]*subs\/alive[\s\S]*subs\/all-1</);
  const partsMsg = formatAllSubMessage(
    { subs: { all: 4500, alive: 10, all_parts: [2000, 2000, 500] } }, {});
  assert.match(partsMsg, /subs\/all-1/);
  assert.match(partsMsg, /subs\/all-3/);
  assert.doesNotMatch(partsMsg, /subs\/all</);
  // 38 parts (74,164 configs) overflow one Telegram message;
  // links must chunk under the 4096-char limit, none lost.
  const many = formatAllSubMessages(
    { subs: { all: 74164, alive: 196,
      all_parts: [...Array(37).fill(2000), 164] } },
    { GITHUB_OWNER: "annalisa81h-cloud", GITHUB_REPO: "testomuv2ra" });
  assert.ok(many.length > 1);
  assert.ok(many.every((m) => m.length <= 4096));
  const joined = many.join("\n");
  for (let i = 1; i <= 38; i++)
    assert.match(joined, new RegExp(`subs/all-${i}</code>`));
  const pm = formatProxyMessages({ items: [
    { channel: "TelMTProto", link: "https://t.me/proxy?server=a.example&port=443&secret=aa",
      tcp: { ok: 2, tested: 2, latency: 80 } },
    { channel: "radikal_ir", link: "https://t.me/proxy?server=b.example&port=443&secret=bb",
      tcp: { ok: 2, tested: 2, latency: 90 } }] });
  assert.equal(pm.length, 1);
  assert.match(pm[0], /<a href="https:\/\/t\.me\/proxy\?server=a\.example[^"]*">پروکسی ۱<\/a>/);
  assert.match(pm[0], />پروکسی ۲<\/a>/);
  // Versioned token verifies; wrong version signature fails.
  const envR = { TELEGRAM_WEBHOOK_SECRET: "s3cret" };
  const uhR = await hashUserId(42, "s3cret");
  const expR = Math.floor(Date.now() / 1000) + 3600;
  const tokR = await personalSubToken(envR, uhR, expR, 3);
  assert.deepEqual(await verifyPersonalSubTokenFull(envR, tokR),
    { userHash: uhR, version: 3 });
  assert.equal(await verifyPersonalSubTokenFull(envR,
    tokR.replace(".3.", ".4.")), null);
  console.log("all-sub/proxy-link/revocable-sub tests passed");
}

// Perf/UX: typing indicator, parallel sub-index fetch, and
// non-blocking bot-user registry (2026-12-29 audit).
{
  const { sendTyping } = await import("../telegram_webhook/worker.js");
  const tEnv = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s",
    GITHUB_TOKEN: "g", GITHUB_OWNER: "o", GITHUB_REPO: "r" };
  // Typing is best-effort: network failure resolves, never throws.
  assert.deepEqual(
    await sendTyping(tEnv, 123, async () => { throw new Error("down"); }),
    { ok: false });
  // A 429 on typing must not sleep/retry in front of real messages.
  let typingCalls = 0;
  const rateLimited = await sendTyping(tEnv, 123, async () => {
    typingCalls += 1;
    return { ok: false, status: 429,
      json: async () => ({ ok: false, parameters: { retry_after: 5 } }) };
  });
  assert.deepEqual(rateLimited, { ok: false });
  assert.equal(typingCalls, 1);
  // Happy path posts sendChatAction with action=typing.
  let typingBody = null;
  await sendTyping(tEnv, 123, async (url, options) => {
    assert.match(String(url), /sendChatAction$/);
    typingBody = JSON.parse(options.body);
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  });
  assert.deepEqual(typingBody, { chat_id: 123, action: "typing" });

  // sendAllSub fetches latest_top10.json and subs/index.json in
  // parallel (both requested before either resolves), and the
  // typing indicator goes out before the first real message.
  const seen = [];
  const pending = [];
  const deferredFetch = (url, options = {}) => {
    seen.push(String(url));
    if (String(url).includes("api.github.com")) {
      return new Promise((resolve) => pending.push({ url: String(url), resolve }));
    }
    return Promise.resolve({ ok: true, status: 200,
      json: async () => ({ ok: true }) });
  };
  const allSubPromise = handleUpdate({
    message: { text: "ساب همه کانفیگ‌ها", chat: { id: 123 },
      from: { id: 456 } },
  }, tEnv, deferredFetch);
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(seen.some((u) => u.includes("latest_top10.json")),
    "top10 fetch started");
  assert.ok(seen.some((u) => u.includes("subs/index.json")),
    "sub index fetch started in parallel, not after top10");
  for (const { url, resolve } of pending) {
    resolve({ ok: true, status: 200, json: async () => (
      url.includes("subs/index.json")
        ? { all: 20, alive: 7, all_parts: [20] }
        : { subs: { all: 10, alive: 5 } }) });
  }
  const allSubResult = await allSubPromise;
  assert.equal(allSubResult.action, "all_sub");
  const typingAt = seen.findIndex((u) => u.includes("sendChatAction"));
  const messageAt = seen.findIndex((u) => u.includes("sendMessage"));
  assert.ok(typingAt !== -1 && messageAt !== -1 && typingAt < messageAt,
    "typing indicator precedes the first message");

  // Registry write goes to ctx.waitUntil: even a hung DO write
  // must not block the pressed action.
  const waited = [];
  const hungEnv = { ...tEnv, PROXY_STORE: {
    idFromName: () => "latest",
    get: () => ({ fetch: () => new Promise(() => {}) }),
  } };
  const helpResult = await handleUpdate({
    message: { text: "/help", chat: { id: 123 }, from: { id: 456 } },
  }, hungEnv, async () => ({ ok: true, status: 200,
    json: async () => ({ ok: true }) }),
  { waitUntil: (p) => waited.push(p) });
  assert.equal(helpResult.action, "help");
  assert.equal(waited.length, 1);
  console.log("typing/parallel-fetch/waitUntil tests passed");
}

// Owner broadcast: batched, ledger-backed, no duplicates on retry,
// non-owner denied.
{
  const { broadcastToUsers } = await import(
    "../telegram_webhook/worker.js");
  const store = new ProxyStore({ storage: {
    data: new Map(),
    async get(k) { return this.data.get(k); },
    async put(k, v) { this.data.set(k, v); },
  } });
  const bEnv = { TELEGRAM_BOT_TOKEN: "t", TELEGRAM_WEBHOOK_SECRET: "s",
    OWNER_CHAT_ID: "111",
    PROXY_STORE: { idFromName: () => "latest",
      get: () => ({ fetch: (url, opts) => store.fetch(
        new Request(url, opts)) }) } };
  const sentTo = [];
  const bFetch = async (url, options) => {
    const body = JSON.parse(options.body);
    sentTo.push(body.chat_id);
    if (body.chat_id === 333) {
      return { ok: false, status: 403,
        json: async () => ({ ok: false,
          description: "bot was blocked by the user" }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  // Owner (111) is not in the registry but must still receive it.
  const users = [{ id: "222" }, { id: "333" },
                 { id: "222" }, { id: "bad" }];
  const sleeps = [];
  const r1 = await broadcastToUsers(bEnv, "سلام", {
    id: "test-b1", users, fetchImpl: bFetch, batchSize: 2,
    delayMs: 1100, sleepImpl: async (ms) => sleeps.push(ms) });
  assert.deepEqual(
    { total: r1.total, sent: r1.sent, failed: r1.failed },
    { total: 3, sent: 2, failed: 1 });
  assert.deepEqual(sleeps, [1100]);  // pause between batches
  const r2 = await broadcastToUsers(bEnv, "سلام", {
    id: "test-b1", users, fetchImpl: bFetch, delayMs: 0 });
  // Retry: successes are never messaged twice, the recorded
  // failure (333, blocked) is retried once.
  assert.equal(r2.sent, 0);
  assert.equal(r2.failed, 1);
  assert.equal(r2.already, 2);
  assert.equal(r2.retried_failed, 1);
  assert.equal(sentTo.length, 4);
  assert.equal(sentTo.filter((x) => x === 111).length, 1);
  // Non-owner /broadcast is denied; owner usage message works.
  const denied = await handleUpdate({
    message: { text: "/broadcast سلام", chat: { id: 222 },
      from: { id: 222 } } }, bEnv, bFetch);
  assert.equal(denied.action, "broadcast_denied");
  const usage = await handleUpdate({
    message: { text: "/broadcast", chat: { id: 111 },
      from: { id: 111 } } }, bEnv, bFetch);
  assert.equal(usage.action, "broadcast_usage");
  console.log("broadcast tests passed");
}
