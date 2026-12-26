import assert from "node:assert/strict";
import {
  formatTop10Messages,
  githubContentsUrl,
  handleUpdate,
  inlineKeyboard,
  replyKeyboard,
  isAllowed,
} from "../telegram_webhook/worker.js";

assert.equal(inlineKeyboard().inline_keyboard[0][0].callback_data, "top10");
assert.deepEqual(replyKeyboard(), {
  keyboard: [[{ text: "دریافت ۱۰ کانفیگ برتر" }]],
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
  assert.match(body.text, /دکمه پایین صفحه/);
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
