import assert from "node:assert/strict";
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
  handleScheduled,
  proxyAgeText,
  isAllowed,
} from "../telegram_webhook/worker.js";

assert.equal(inlineKeyboard().inline_keyboard[0][0].callback_data, "top10");
assert.deepEqual(replyKeyboard(), {
  keyboard: [[{ text: "دریافت ۱۰ کانفیگ برتر" }, { text: "پروکسی" }]],
  resize_keyboard: true,
  is_persistent: true,
});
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
assert.equal(result.count, 1);
assert.ok(calls.some((call) => call.url.includes("answerCallbackQuery")));
assert.ok(calls.some((call) => call.url.includes("api.github.com")));
assert.ok(calls.some((call) => {
  if (!call.url.includes("sendMessage")) return false;
  const body = JSON.parse(call.options.body);
  return body.reply_markup?.keyboard?.[0]?.[0]?.text ===
      "دریافت ۱۰ کانفیگ برتر" &&
    body.reply_markup?.resize_keyboard === true &&
    body.reply_markup?.is_persistent === true;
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
assert.equal(calls.length, 1);
assert.ok(calls[0].url.includes("sendMessage"));
{
  const body = JSON.parse(calls[0].options.body);
  assert.match(body.text, /دکمه‌های پایین صفحه/);
  assert.deepEqual(body.reply_markup, replyKeyboard());
}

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
assert.equal(buttonResult.action, "top10");
assert.equal(buttonResult.count, 1);
assert.ok(calls.some((call) => call.url.includes("api.github.com")));
assert.ok(calls.some((call) => {
  if (!call.url.includes("sendMessage")) return false;
  const body = JSON.parse(call.options.body);
  return body.text.includes("🇩🇪 آلمان 1") &&
    body.reply_markup?.keyboard?.[0]?.[0]?.text ===
      "دریافت ۱۰ کانفیگ برتر";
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
assert.equal(friendButton.action, "top10");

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
  }] }).join("\n"), /اتصال پروکسی 1/);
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
  assert.equal(proxyResult.count, 10);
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
  const sched = await handleScheduled(storeEnv, schedFetch);
  assert.equal(sched.count, 10);
  assert.equal(sched.stored, true);
  assert.equal(storedPayload.items.length, 10);
}
console.log("precomputed proxy tests passed");
