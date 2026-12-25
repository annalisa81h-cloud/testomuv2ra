import assert from "node:assert/strict";
import {
  formatTop10Messages,
  githubContentsUrl,
  handleUpdate,
  inlineKeyboard,
  isAllowed,
} from "../telegram_webhook/worker.js";

assert.equal(inlineKeyboard().inline_keyboard[0][0].callback_data, "top10");
assert.equal(isAllowed({ ALLOWED_CHAT_IDS: "123" }, 123, 999), true);
assert.equal(isAllowed({ ALLOWED_CHAT_IDS: "123" }, 999, 999), false);
assert.match(
  githubContentsUrl({ GITHUB_OWNER: "o", GITHUB_REPO: "r" }),
  /repos\/o\/r\/contents\/latest_top10\.json\?ref=main$/,
);

const payload = {
  generated_at: "2026-12-25T00:00:00+00:00",
  items: [{
    rank: 1,
    name: "Fast <Iran>",
    config: "vless://example",
    iran_status: "iran_home_ok",
    latency_ms: 123,
    speed_mbps: 25.5,
  }],
};
const messages = formatTop10Messages(payload);
assert.match(messages.join("\n"), /Fast &lt;Iran&gt;/);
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
  return body.reply_markup?.inline_keyboard?.[0]?.[0]?.callback_data === "top10";
}));

console.log("webhook tests passed");
