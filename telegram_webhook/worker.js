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
// Pressing the button never starts a new scan.

const CALLBACK_DATA = "top10";
const BUTTON_TEXT = "دریافت ۱۰ کانفیگ برتر";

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
    keyboard: [[{ text: BUTTON_TEXT }]],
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

export async function handleUpdate(update, env, fetchImpl = fetch) {
  const message = update?.message;
  const callback = update?.callback_query;

  if (message?.text && /^\/start(?:@\w+)?(?:\s|$)/.test(message.text)) {
    const chatId = message.chat?.id;
    const userId = message.from?.id;
    if (!isAllowed(env, chatId, userId)) return { ok: true, ignored: true };
    await telegram(env, "sendMessage", {
      chat_id: chatId,
      text: "برای گرفتن آخرین کانفیگ‌ها دکمه پایین صفحه رو بزن:",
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
  async fetch(request, env) {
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
      await handleUpdate(update, env);
    } catch (_error) {
      // Return 200 after a handler failure so Telegram does not retry
      // the same update repeatedly; details stay out of the response.
      return Response.json({ ok: false });
    }
    return Response.json({ ok: true });
  },
};
