#!/usr/bin/env python3
"""Headless config scan for GitHub Actions (every 30 minutes).

Runs the MuseWarpHunter v9 logic (scanner_core.py) on a GitHub
ubuntu runner with direct egress — NOT on Van's system and NOT on
Muse's server. Fetches all preset free sources, dedup-first,
3-stage funnel (works -> Muse country -> works for Muse), hunts
until 5 clean configs, writes outputs and sends the result to
Telegram: clean configs in order with name+country, usable (risky)
separately in the same format.

2026-12-25 tuning after the first real GitHub run (32756 fetched ->
16919 deduped -> only 50 working -> 27 usable, 0 clean, top list
dominated by ~1020ms same-provider Shadowsocks that did not ping
from Iran): TCP-check ALL deduped configs, tunnel-test up to 3000
survivors prioritising curated/Iran-tested sources and
Reality/TLS:443 configs, stage-3 hunt up to 600 likeliest-clean
candidates, slow (>800ms) configs sink to the bottom of the
Telegram list, and the top list is diversified by exit ASN/org.

Telegram channels ConfigX2ray, SOSkeyNET and IranProxyPlus are
also sources: the latest 50 messages of each are read from the
public web preview (https://t.me/s/<channel>, paginated with
?before=<msg_id>) and config links are extracted from the text.
The @FreeAliensBot bot is deliberately NOT a source: a bot has no
public channel/web preview to scrape, and GitHub Actions has no
Telegram user account to chat with it. Automating a user account
(session login) would risk that account being banned, so configs
from the bot must reach the scan another way (e.g. Van forwards
them to a public channel of his own, or pastes the links).

Secrets come ONLY from environment variables (GitHub Actions
secrets): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID and the optional
WARP_WIREGUARD_CONF (a warp.conf generated ONCE by Van; a fresh
WARP account is never registered per run). Secrets are never
printed; error messages are redacted.

Usage: python3 run_scan.py [--send-telegram] [--output-dir output]
Stdlib only.
"""
import argparse
import base64
import datetime
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanner_core as core

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CORE_PATH = os.path.join(BASE, "core", "sing-box")

# Caps sized for GitHub Actions: TCP-check everything (cheap), then
# spend the tunnel budget on prioritised survivors. Target total
# run < ~10 minutes; DEADLINE_SECONDS is the hard guard (job
# timeout is 25 minutes). Stage sub-deadlines keep a slow stage 1
# from starving the stage-3 clean hunt.
TCP_CONCURRENCY = 800
TCP_TIMEOUT = 1.5
TCP_DEADLINE_SECONDS = 3 * 60
TUNNEL_WORKERS = 50
STAGE1_TUNNEL_TIMEOUT = 8
STAGE3_TUNNEL_TIMEOUT = 10
STAGE1_CAP = 3000       # prioritised TCP survivors tunnel-tested
STAGE1_DEADLINE_SECONDS = 9 * 60
STAGE3_CAP = 600        # likeliest-clean Muse-country candidates
STAGE3_BATCH = 60       # hunt: stop early once HUNT_CLEAN_TARGET hit
HUNT_CLEAN_TARGET = 5
DEADLINE_SECONDS = 14 * 60
TOP_N = 10
TOP_MAX_PER_ASN = 2     # diversity cap in the Telegram top list
SLOW_MS = 800           # >800ms = slow: sinks below fast risky
TELEGRAM_LIMIT = 4096


def log(msg):
    print("[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg),
          flush=True)


# ---------------------------------------------------------------------------
# Source prioritisation (Iran reachability signal)
# ---------------------------------------------------------------------------
# Lower priority number = tested earlier. Curated / Iran-tested lists
# first (CNT-Cafe claims testing from a real Iranian residential IP),
# then Van's own subscriptions, then the big aggregator lists whose
# configs are mostly dead or unreachable from Iran.

def _extra_source(name_prefix):
    for name, url in core.EXTRA_FREE_SOURCES:
        if name.startswith(name_prefix):
            return name, url
    return None


# ---------------------------------------------------------------------------
# Telegram channel sources (public web preview, latest 50 messages)
# ---------------------------------------------------------------------------
# Van asked for these channels' last 50 messages as config sources.
# They are read from the public preview at https://t.me/s/<channel>
# (~20 messages per page, older pages via ?before=<msg_id>) — no
# Telegram account or token needed. Fresh, Iran-focused channel
# configs get priority 1, right after CNT-Cafe.
#
# @FreeAliensBot is NOT included: a bot cannot be scraped like a
# channel (no public preview), and GitHub Actions has no Telegram
# user account to interact with it. Automating a user account
# (session login) risks a ban. Van can forward bot configs to a
# public channel of his own or paste the links instead.

TELEGRAM_CHANNELS = ("ConfigX2ray", "SOSkeyNET", "IranProxyPlus")
TELEGRAM_MESSAGES_PER_CHANNEL = 50
TELEGRAM_MAX_PAGES = 4        # ~20 messages/page -> 50 within 3 pages
TELEGRAM_FETCH_TIMEOUT = 20
TELEGRAM_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

_CONFIG_LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard)://[^\s<>\"']+",
    re.IGNORECASE)
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")


def _clean_config_link(link):
    link = html.unescape(link).strip()
    link = link.rstrip(".,;")
    # Drop a wrapping closing bracket only when it is unbalanced,
    # so "(vless://...#name)" in prose does not corrupt the link.
    for close, open_ in ((")", "("), ("]", "["), ("}", "{")):
        while link.endswith(close) and link.count(close) > link.count(open_):
            link = link[:-1].rstrip(".,;")
    return link


def _decode_b64_blob(blob):
    """Decode a possible base64 subscription blob; return its text
    only if it actually contains config links, else ''."""
    compact = blob.strip().replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        decoded = base64.b64decode(compact, validate=False).decode(
            "utf-8", "replace")
    except Exception:
        return ""
    return decoded if "://" in decoded else ""


def extract_configs_from_text(text):
    """Config links from one Telegram message text: plain links
    (HTML entities unescaped), several per message, plus links
    hidden inside base64 subscription blobs. Order preserved,
    duplicates removed."""
    text = html.unescape(text or "")
    found, seen = [], set()

    def add(link):
        link = _clean_config_link(link)
        if link and link not in seen:
            seen.add(link)
            found.append(link)

    for match in _CONFIG_LINK_RE.finditer(text):
        add(match.group(0))
    for match in _B64_BLOB_RE.finditer(text):
        decoded = _decode_b64_blob(match.group(0))
        for inner in _CONFIG_LINK_RE.finditer(decoded):
            add(inner.group(0))
    return found


class _TelegramPreviewParser(HTMLParser):
    """Extract (message_id, text) from a t.me/s/<channel> page.

    Message roots are divs with class tgme_widget_message and a
    data-post="<channel>/<id>" attribute; the visible text lives in
    a nested tgme_widget_message_text (or caption) div. Link hrefs
    inside the text are kept as extra lines, since channels often
    hide the config/subscription behind a tappable link."""

    _VOID_TAGS = {"br", "img", "input", "link", "meta", "hr", "source"}
    _TEXT_CLASSES = ("tgme_widget_message_text",
                     "tgme_widget_message_caption")

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.messages = []          # [(msg_id, text)] in page order
        self._stack = []            # [(tag, is_message, is_text)]
        self._current_id = None
        self._current_parts = []

    def _in_message(self):
        return any(is_msg for _t, is_msg, _x in self._stack)

    def _in_text(self):
        return any(is_text for _t, _m, is_text in self._stack)

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        classes = (attr.get("class") or "").split()
        if tag == "br":
            if self._in_text():
                self._current_parts.append("\n")
            return
        is_message = ("tgme_widget_message" in classes
                      and "/" in (attr.get("data-post") or ""))
        is_text = any(c in classes for c in self._TEXT_CLASSES)
        if is_message and not self._in_message():
            try:
                self._current_id = int(
                    attr["data-post"].rsplit("/", 1)[1])
            except (ValueError, IndexError):
                self._current_id = None
            self._current_parts = []
        if tag == "a" and self._in_text():
            href = attr.get("href") or ""
            if "://" in href:
                self._current_parts.append("\n" + href + "\n")
        if tag not in self._VOID_TAGS:
            self._stack.append((tag, is_message, is_text))

    def handle_startendtag(self, tag, attrs):
        if tag == "br" and self._in_text():
            self._current_parts.append("\n")

    def handle_data(self, data):
        if self._in_text() and self._current_id is not None:
            self._current_parts.append(data)

    def handle_endtag(self, tag):
        # Pop up to the matching open tag (tolerates minor nesting
        # mismatches in Telegram's markup).
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                popped = self._stack[i:]
                del self._stack[i:]
                break
        else:
            return
        if any(is_msg for _t, is_msg, _x in popped):
            if self._current_id is not None:
                self.messages.append(
                    (self._current_id, "".join(self._current_parts)))
            self._current_id = None
            self._current_parts = []


def parse_telegram_channel_page(page_html):
    """[(msg_id, text)] from one t.me/s page, oldest first as shown.
    Empty when the channel has web preview disabled or the page is
    a join/redirect page without widget messages."""
    if not page_html or "tgme_widget_message" not in page_html:
        return []
    parser = _TelegramPreviewParser()
    try:
        parser.feed(page_html)
        parser.close()
    except Exception:
        pass
    return parser.messages


def fetch_telegram_channel(channel,
                           limit=TELEGRAM_MESSAGES_PER_CHANNEL,
                           opener=None, log_fn=None):
    """Config links from the latest `limit` messages of a public
    Telegram channel, newest message first.

    Pages backwards with ?before=<oldest_msg_id_on_page> until the
    limit is reached, pages run out/repeat, or TELEGRAM_MAX_PAGES
    is hit. Any failure (preview disabled, 404, 429 rate-limit,
    network error) logs and returns whatever was collected so far
    — other sources are never blocked by one channel."""
    log_fn = log_fn or log
    open_fn = opener or urllib.request.urlopen
    by_id = {}
    before = None
    for _page in range(TELEGRAM_MAX_PAGES):
        url = "https://t.me/s/%s" % urllib.parse.quote(channel)
        if before is not None:
            url += "?before=%d" % before
        req = urllib.request.Request(url, headers={
            "User-Agent": TELEGRAM_USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        })
        try:
            with open_fn(req, timeout=TELEGRAM_FETCH_TIMEOUT) as resp:
                page_html = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            log_fn("Telegram channel %s: HTTP %s, skipping%s"
                   % (channel, exc.code,
                      " (rate-limited)" if exc.code == 429 else ""))
            break
        except Exception as exc:
            log_fn("Telegram channel %s: fetch failed (%s), skipping"
                   % (channel, type(exc).__name__))
            break
        messages = parse_telegram_channel_page(page_html)
        if not messages:
            log_fn("Telegram channel %s: no web-preview messages "
                   "(preview disabled?), skipping" % channel)
            break
        new = [m for m in messages if m[0] not in by_id]
        for msg_id, text in messages:
            by_id.setdefault(msg_id, text)
        if len(by_id) >= limit or not new:
            break
        oldest = min(msg_id for msg_id, _t in messages)
        if oldest <= 1:
            break  # reached the channel's first message
        if before is not None and oldest >= before:
            break  # pagination not advancing; avoid looping
        before = oldest
    latest = sorted(by_id.items(), key=lambda kv: kv[0],
                    reverse=True)[:limit]
    links, seen = [], set()
    for _msg_id, text in latest:
        for link in extract_configs_from_text(text):
            if link not in seen:
                seen.add(link)
                links.append(link)
    log_fn("Telegram channel %s: %d message(s) scanned, %d config(s)"
           % (channel, len(latest), len(links)))
    return links


def ordered_preset_sources():
    """[(priority, short_label, url_or_None_for_direct_configs)]"""
    out = []

    def add(priority, label, entry):
        if entry:
            out.append((priority, label, entry[1]))

    add(0, "CNT-Cafe", _extra_source("CNT-Cafe"))
    # Fresh Telegram channel configs (latest 50 messages each),
    # same priority tier as Alirewa's curated top-100.
    for channel in TELEGRAM_CHANNELS:
        out.append((1, "TG:" + channel, "https://t.me/s/" + channel))
    add(1, "Alirewa-top100", _extra_source("Alirewa/V2ray-Configs (top"))
    add(2, "morpheus-lite", _extra_source("morpheusadam"))
    for url in core.PRESET_SOURCES:
        out.append((3, "Van-sub", url))
    out.append((3, "Van-direct", None))  # PRESET_CONFIGS, no fetch
    add(4, "Alirewa-full", _extra_source("Alirewa/V2ray-Configs (full"))
    used = {url for _p, _l, url in out if url}
    for name, url in core.EXTRA_FREE_SOURCES:
        if url not in used:
            short = name.split("/")[0].split(" (")[0]
            out.append((5, short, url))
    return out


def fetch_prioritized_links(collect_fn=None, log_fn=None,
                            telegram_fn=None):
    """Fetch every preset source; return [(link, label, priority)]
    in priority order. Sources fetch in parallel, order preserved."""
    collect_fn = collect_fn or core.collect_links
    telegram_fn = telegram_fn or fetch_telegram_channel
    log_fn = log_fn or log
    sources = ordered_preset_sources()

    def fetch_one(entry):
        priority, label, url = entry
        if url is None:
            return list(core.PRESET_CONFIGS)
        if url.startswith("https://t.me/s/"):
            channel = url.rsplit("/", 1)[1]
            try:
                return telegram_fn(channel, log_fn=log_fn)
            except Exception as exc:
                log_fn("Telegram channel %s: failed (%s), skipping"
                       % (channel, type(exc).__name__))
                return []
        return collect_fn([url], log=log_fn)

    with ThreadPoolExecutor(max_workers=16) as pool:
        fetched = list(pool.map(fetch_one, sources))
    tagged = []
    for (priority, label, _url), links in zip(sources, fetched):
        for link in links or []:
            tagged.append((link, label, priority))
    return tagged


def iran_reachability_score(cfg):
    """Higher = likelier to connect from Iran: Reality/TLS on 443
    survives filtering far better than plain ws/ss on odd ports."""
    params = cfg.params or {}
    vmess = cfg.vmess or {}
    security = str(params.get("security") or vmess.get("tls")
                   or "").lower()
    score = 0
    if security == "reality":
        score += 3
    elif security == "tls" or cfg.protocol == "trojan":
        score += 2
    if cfg.port == 443:
        score += 2
    elif cfg.port in (8443, 2053, 2083, 2087, 2096):
        score += 1
    if cfg.protocol == "hysteria2":
        score += 1  # UDP/QUIC often passes where TCP is throttled
    return score


def prepare_prioritized(tagged, max_per_host_port=3, log_fn=None):
    """Parse + dedup-first, keeping source priority on each config.

    Configs are ordered by (source priority, Iran-reachability)
    BEFORE dedup, so the per-host cap and duplicate slots keep the
    curated/Iran-friendly copy instead of a big-list copy."""
    log_fn = log_fn or log
    parsed = []
    unparsed = 0
    for idx, (link, label, priority) in enumerate(tagged):
        cfg = core.parse_config(link)
        if cfg is None:
            unparsed += 1
            continue
        cfg.source_label = label
        cfg.source_priority = priority
        cfg.source_index = idx
        parsed.append(cfg)
    parsed.sort(key=lambda c: (c.source_priority,
                               -iran_reachability_score(c),
                               c.source_index))
    unique, dedup_stats = core.dedup_configs_with_stats(
        parsed, max_per_host_port=max_per_host_port)
    stats = {"fetched": len(tagged), "parsed": len(parsed),
             "unparsed": unparsed}
    stats.update(dedup_stats)
    log_fn("Pre-scan list: %d fetched -> %d parsed -> %d after dedup "
           "(removed %d). Curated sources first: CNT-Cafe, Telegram "
           "channels, Alirewa-top100, morpheus-lite, Van subs, then "
           "big lists."
           % (stats["fetched"], stats["parsed"], stats["output"],
              stats["removed"]))
    return unique, stats


def source_label(res):
    return getattr(res.config, "source_label", "") or ""


def source_priority(res):
    return getattr(res.config, "source_priority", 5)


# ---------------------------------------------------------------------------
# Stage ordering / selection
# ---------------------------------------------------------------------------

def stage1_order_key(res):
    """Tunnel-test order: curated sources first, then
    Reality/TLS:443, then fastest TCP."""
    return (min(source_priority(res), 5),
            -iran_reachability_score(res.config),
            res.tcp_latency_ms if res.tcp_latency_ms >= 0 else 1e9)


def select_stage1(alive, cap=STAGE1_CAP):
    return sorted(alive, key=stage1_order_key)[:cap]


def stage3_order_key(res):
    """Clean-hunt order: non-hosting/proxy first (stage-1 ip-api
    flags), slow last, curated sources before big lists, then
    latency."""
    latency = res.latency_ms if res.latency_ms >= 0 else 1e9
    return (bool(res.ip_risky), latency > SLOW_MS,
            min(source_priority(res), 5), latency)


def order_stage3(candidates):
    return sorted(candidates, key=stage3_order_key)


# ---------------------------------------------------------------------------
# Telegram top-list quality: sorting + ASN diversity + slow filter
# ---------------------------------------------------------------------------

def usable_tier(res):
    """0 clean, 1 fast risky, 2 slow risky (always last, even if
    its IP is not flagged hosting — a 1020ms config must never
    outrank a 202ms one)."""
    if core.is_clean_result(res):
        return 0
    if res.latency_ms and res.latency_ms > SLOW_MS:
        return 2
    return 1


def sort_usable(results):
    return sorted(results, key=lambda r: (
        usable_tier(r),
        r.latency_ms if r.latency_ms >= 0 else 1e9,
        min(source_priority(r), 5)))


def asn_key(res):
    """Diversity key: AS number if known, else org, else exit /24,
    else unique per config (unknown ASN must not collapse list)."""
    m = re.search(r"AS(\d+)", res.ip_asn or "", re.IGNORECASE)
    if m:
        return ("asn", m.group(1), (res.country or "").upper())
    org = (res.ip_org or "").strip().lower()
    if org:
        return ("org", org, (res.country or "").upper())
    parts = (res.exit_ip or "").split(".")
    if len(parts) == 4:
        return ("net24", ".".join(parts[:3]), (res.country or "").upper())
    return ("unique", id(res), "")


def select_top(items, limit=TOP_N, max_per_asn=TOP_MAX_PER_ASN):
    """Diversified top list from already-sorted usable results.

    Dedups by exit IP, caps each exit ASN/org+country at
    max_per_asn, and keeps slow (>800ms) configs out of the top
    unless fewer than 3 fast ones exist (then slow fill the tail,
    still after every fast config). Returns (shown, hidden_count)
    where hidden_count counts usable configs not shown."""
    ordered = sort_usable(items)
    seen_ips = set()
    per_asn = {}
    fast, slow = [], []
    for res in ordered:
        if res.exit_ip:
            if res.exit_ip in seen_ips:
                continue
            seen_ips.add(res.exit_ip)
        key = asn_key(res)
        if per_asn.get(key, 0) >= max_per_asn:
            continue
        per_asn[key] = per_asn.get(key, 0) + 1
        if usable_tier(res) == 2:
            slow.append(res)
        else:
            fast.append(res)
    shown = fast[:limit]
    if len(shown) < 3:
        shown += slow[:limit - len(shown)]
    return shown, max(0, len(items) - len(shown))


def flag(cc):
    cc = (cc or "").upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)


def config_name(res):
    name = urllib.parse.unquote(res.config.name or "").strip()
    if name:
        return name[:80]
    return "%s %s:%s" % (res.config.protocol, res.config.host,
                         res.config.port)


def format_section(title, items, empty_text):
    lines = [title]
    if not items:
        lines.append(empty_text)
        return lines
    shown, hidden = select_top(items)
    for i, res in enumerate(shown, 1):
        label = source_label(res)
        tag = " [%s]" % label if label else ""
        slow = " 🐌" if usable_tier(res) == 2 else ""
        lines.append("%d. %s — %s %s — %.0fms%s%s" % (
            i, config_name(res), flag(res.country), res.country or "?",
            res.latency_ms if res.latency_ms >= 0 else -1, tag, slow))
        lines.append(res.config.raw)
    if hidden:
        lines.append("… و %d تای دیگه (کندها و تکراری‌های هم‌ارائه‌دهنده "
                     "حذف شدن؛ بقیه توی فایل خروجی هستن)" % hidden)
    return lines


def warp_section(warp):
    """warp: None (not configured) or dict with ok/country/latency/
    usable/risk/error. Never contains keys or the conf text."""
    if warp is None:
        return []
    lines = ["", "☁️ وارپ (WARP):"]
    if warp.get("error"):
        lines.append("تست وارپ نشد: %s" % warp["error"])
        return lines
    lines.append(
        "خروجی %s %s — %.0fms — %s" % (
            flag(warp.get("country")), warp.get("country") or "?",
            warp.get("latency_ms", -1),
            "یوزبل ✅" if warp.get("usable") else "برای Muse مناسب نیست ❌"))
    if warp.get("risk"):
        lines.append("ریسک: %s (آی‌پی کلادفلر ممکنه سر لاگین گیر بده؛ "
                     "لاگین تضمینی نیست)" % warp["risk"])
    return lines


def build_telegram_message(funnel, clean, risky, when, warp=None):
    lines = [
        "🔎 نتیجه اسکن کانفیگ — %s (تهران)" % when,
        "قیف: %d گرفته شد ← %d بعد از حذف تکراری ← %d سالم ← "
        "%d کشور Muse ← %d یوزبل (%d کلین، %d ریسکی)" % (
            funnel["fetched"], funnel["after_dedup"], funnel["working"],
            funnel["muse_country"], funnel["usable"], funnel["clean"],
            funnel["risky"]),
        "",
    ]
    lines += format_section(
        "✅ کلین‌ها (به ترتیب بهترین):", clean,
        "کلینی پیدا نشد ❌ این اسکن هیچ کانفیگ تمیزی نداشت. "
        "اسکن بعدی گسترده‌تر می‌گرده؛ وارپ رو هم امتحان کن "
        "(راهنما توی README ریپو).")
    lines.append("")
    lines += format_section(
        "⚠️ یوزبل‌ها (ریسکی — آی‌پی دیتاسنتری، ممکنه something went wrong بدن):",
        risky, "یوزبل ریسکی هم پیدا نشد.")
    lines += warp_section(warp)
    lines.append("")
    lines.append("نکته: اسکن از سرورهای GitHub انجام شده، نه از اینترنت ایران؛ "
                 "وصل شدن از ایران تضمینی نیست. اول کلین‌ها رو امتحان کن. "
                 "برچسب داخل [] منبع کانفیگه؛ CNT-Cafe از ایران تست شده و "
                 "TG یعنی کانال تلگرام.")
    return "\n".join(lines) + "\n"


def split_message(text, limit=TELEGRAM_LIMIT):
    """Split into <=limit-char chunks on line boundaries. A single
    over-long line (a config link) is hard-split as a last resort."""
    chunks, current = [], ""
    for line in text.split("\n"):
        while len(line) > limit:
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:limit])
            line = line[limit:]
        candidate = line if not current else current + "\n" + line
        if len(candidate) > limit:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current.strip():
        chunks.append(current)
    return chunks


def redact(text, secret):
    if secret:
        text = text.replace(secret, "***")
    return text


def send_telegram(message, token, chat_id, opener=None):
    """Send message (split if needed) via Bot API. Returns count sent.
    Raises RuntimeError with a redacted message on failure."""
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is not set")
    if not chat_id:
        raise RuntimeError("TELEGRAM_CHAT_ID is not set")
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    open_fn = opener or urllib.request.urlopen
    sent = 0
    for chunk in split_message(message):
        body = json.dumps({"chat_id": chat_id, "text": chunk,
                           "disable_web_page_preview": True}).encode()
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json"})
        try:
            with open_fn(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:
            raise RuntimeError(redact(
                "Telegram send failed: %s" % exc, token))
        if not data.get("ok"):
            raise RuntimeError(redact(
                "Telegram API error: %s" % data.get("description", data),
                token))
        sent += 1
    return sent


# ---------------------------------------------------------------------------
# Optional WARP from a one-time-generated conf secret
# ---------------------------------------------------------------------------
# Registering a fresh WARP account every 30 minutes would spam
# Cloudflare and hit rate limits, so this NEVER registers. Van
# generates warp.conf ONCE (v9 app ☁ button or wgcf) and stores its
# text as the WARP_WIREGUARD_CONF GitHub secret; each run only
# tests that same account and reports exit country/latency.

def parse_warp_conf(text):
    """Parse warp.conf text into a core.test_warp account dict.
    Raises ValueError with a secret-free message on bad input."""
    fields = {}
    reserved = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.search(r"reserved[^0-9]*\[?([0-9,\s]+)\]?",
                          line, re.IGNORECASE)
            if m:
                reserved = [int(x) for x in
                            re.findall(r"\d+", m.group(1))][:3]
            continue
        if line.startswith("[") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip().lower()] = value.strip()
    private_key = fields.get("privatekey", "")
    peer_key = fields.get("publickey", "")
    address = fields.get("address", "")
    endpoint = fields.get("endpoint", "")
    if not private_key or not peer_key or not address or not endpoint:
        raise ValueError("WARP_WIREGUARD_CONF is missing PrivateKey/"
                         "PublicKey/Address/Endpoint")
    v4 = v6 = ""
    for part in address.split(","):
        part = part.strip().split("/")[0]
        if ":" in part:
            v6 = part
        elif part:
            v4 = part
    if not v4:
        raise ValueError("WARP_WIREGUARD_CONF has no IPv4 address")
    if endpoint.startswith("["):
        m = re.match(r"\[([^\]]+)\]:(\d+)$", endpoint)
        if not m:
            raise ValueError("WARP_WIREGUARD_CONF endpoint is invalid")
        host, port = m.group(1), int(m.group(2))
    else:
        host, sep, port_s = endpoint.rpartition(":")
        if not sep or not port_s.isdigit():
            raise ValueError("WARP_WIREGUARD_CONF endpoint is invalid")
        port = int(port_s)
    if fields.get("reserved"):
        reserved = [int(x) for x in
                    re.findall(r"\d+", fields["reserved"])][:3]
    return {"private_key": private_key, "peer_public_key": peer_key,
            "address_v4": v4, "address_v6": v6,
            "endpoint_host": host, "endpoint_port": port,
            "reserved": reserved}


def test_warp_secret(conf_text, tester, allowed, excluded):
    """Test the secret WARP conf; return a message-ready dict.
    Returns None when the secret is absent/empty (skip silently)."""
    if not (conf_text or "").strip():
        return None
    try:
        account = parse_warp_conf(conf_text)
    except ValueError as exc:
        return {"error": str(exc)}
    try:
        res = core.test_warp(tester, account, allowed_countries=allowed,
                             excluded_countries=excluded, log=log)
    except Exception as exc:  # never leak conf contents
        return {"error": "WARP test error (%s)" % type(exc).__name__}
    if res is None or not res.tunnel_ok:
        return {"error": "تونل وارپ بالا نیومد (UDP شاید بسته‌ست)"}
    return {"country": res.country, "latency_ms": res.latency_ms,
            "usable": bool(res.muse_usable),
            "risk": res.muse_risk or core.muse_risk_rating(res)}


def parallel(items, fn, workers, deadline):
    out = []
    if not items:
        return out
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(fn, it): it for it in items}
        for fut in as_completed(futures):
            if time.time() > deadline:
                log("Deadline guard hit; stopping this stage early.")
                break
            try:
                out.append(fut.result())
            except Exception as exc:
                log("worker error: %s" % exc)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--send-telegram", action="store_true")
    ap.add_argument("--output-dir", default=os.path.join(BASE, "output"))
    ap.add_argument("--core", default=os.environ.get(
        "SING_BOX_PATH", DEFAULT_CORE_PATH))
    args = ap.parse_args(argv)
    started = time.time()
    deadline = started + DEADLINE_SECONDS
    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)
    if not os.path.isfile(args.core):
        print(json.dumps({"ok": False,
                          "error": "sing-box core missing: " + args.core}))
        return 1

    # Fetch (prioritised sources) + dedup-first, before any test.
    tagged = fetch_prioritized_links()
    configs, stats = prepare_prioritized(tagged, max_per_host_port=3)
    funnel = {"fetched": stats["fetched"], "parsed": stats["parsed"],
              "after_dedup": len(configs),
              "duplicates_removed": stats["removed"],
              "per_protocol": stats["per_protocol"],
              "total": len(configs), "tcp_alive": 0, "working": 0,
              "deduped": 0, "muse_country": 0, "usable": 0,
              "clean": 0, "risky": 0}

    # Stage 1a: TCP pre-check of ALL deduped configs. Hysteria2 is
    # UDP, so a TCP probe would wrongly kill it — pass it through.
    log("Stage 1 TCP check of ALL %d deduped configs" % len(configs))

    def tcp_probe(cfg):
        if cfg.protocol == "hysteria2":
            return cfg, (True, 500.0)
        return cfg, core.tcp_check(cfg.host, cfg.port, TCP_TIMEOUT)

    tcp = parallel(configs, tcp_probe, TCP_CONCURRENCY,
                   min(deadline, started + TCP_DEADLINE_SECONDS))
    results = {}
    alive = []
    for cfg, (ok, latency) in tcp:
        res = core.Result(config=cfg, tcp_ok=ok, tcp_latency_ms=latency,
                          latency_ms=latency if ok else -1, stage=1,
                          reason="" if ok else "TCP connect failed (stage 1)")
        results[id(cfg)] = res
        if ok:
            alive.append(res)
    funnel["tcp_alive"] = len(alive)
    selected = select_stage1(alive)
    log("Stage 1: %d TCP alive of %d checked, tunnel-testing %d "
        "prioritised (curated sources + Reality/TLS:443 first)"
        % (len(alive), len(tcp), len(selected)))

    # Stage 1b: one lightweight tunnel request per selected survivor.
    tester1 = core.TunnelTester(args.core, timeout=STAGE1_TUNNEL_TIMEOUT)
    stage1 = parallel(selected,
                      lambda r: tester1.test_stage1(r.config),
                      TUNNEL_WORKERS,
                      min(deadline, started + STAGE1_DEADLINE_SECONDS))
    tester1.kill_all()
    for res in stage1:
        res.tcp_ok = True
        results[id(res.config)] = res
    working = [r for r in results.values() if r.tunnel_ok]
    funnel["working"] = len(working)
    deduped = core.dedup_by_exit_ip(working)
    funnel["deduped"] = len(deduped)
    log("Stage 1: %d working, %d unique exit IPs"
        % (len(working), len(deduped)))

    # Stage 2: Muse country (local filter), likeliest-clean first.
    allowed = core.default_allowed_countries()
    excluded = core.parse_excluded_countries(core.DEFAULT_EXCLUDED_COUNTRIES)
    candidates = []
    for res in order_stage3(deduped):
        gate_ok, gate_reason = core.country_gate(
            res.country, allowed=allowed, excluded=excluded)
        res.stage = 2
        if gate_ok:
            res.reason = ("working, %s in Muse launch list (stage 2)"
                          % (res.country or "?"))
            candidates.append(res)
        else:
            res.muse_usable = False
            res.reason = "%s (stage 2)" % gate_reason
            res.muse_risk = core.muse_risk_rating(res)
    funnel["muse_country"] = len(candidates)
    log("Stage 2: %d in Muse countries, stage-3 hunting up to %d "
        "(non-hosting first, slow last)"
        % (len(candidates), min(len(candidates), STAGE3_CAP)))

    # Stage 3 in batches, hunting until HUNT_CLEAN_TARGET clean.
    # exclude_hosting=False so risky-but-usable configs are still
    # listed separately; clean criteria are unchanged.
    tester3 = core.TunnelTester(args.core, timeout=STAGE3_TUNNEL_TIMEOUT)
    tested = 0
    for start in range(0, min(len(candidates), STAGE3_CAP), STAGE3_BATCH):
        if time.time() > deadline:
            log("Deadline guard hit before stage-3 batch.")
            break
        batch = candidates[start:start + STAGE3_BATCH]
        parallel(batch,
                 lambda r: tester3.test_stage3(r, excluded, allowed, False),
                 TUNNEL_WORKERS, deadline)
        tested += len(batch)
        clean_so_far = sum(
            1 for r in candidates[:tested]
            if r.muse_usable and core.is_clean_result(r))
        log("Stage 3: tested %d, clean so far %d" % (tested, clean_so_far))
        if clean_so_far >= HUNT_CLEAN_TARGET:
            log("Clean hunt target reached (%d clean); stopping stage 3."
                % clean_so_far)
            break

    # Optional WARP test from the one-time conf secret (never
    # registers a new account).
    warp = None
    if time.time() < deadline:
        warp = test_warp_secret(
            os.environ.get("WARP_WIREGUARD_CONF", ""),
            tester3, allowed, excluded)
        if warp is not None:
            log("WARP secret test: %s" % (
                warp.get("error") or
                "%s %.0fms usable=%s" % (warp.get("country"),
                                         warp.get("latency_ms", -1),
                                         warp.get("usable"))))
    tester3.kill_all()

    all_results = list(results.values())
    verified = core.dedup_by_exit_ip(all_results)
    usable = sort_usable([r for r in verified if r.muse_usable])
    clean = [r for r in usable if core.is_clean_result(r)]
    risky = [r for r in usable if not core.is_clean_result(r)]
    funnel["usable"] = len(usable)
    funnel["clean"] = len(clean)
    funnel["risky"] = len(risky)
    export = core.export_results(all_results, output_dir, funnel=funnel)

    try:
        from zoneinfo import ZoneInfo
        when = datetime.datetime.now(ZoneInfo("Asia/Tehran")).strftime(
            "%Y-%m-%d %H:%M")
    except Exception:
        when = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    message = build_telegram_message(funnel, clean, risky, when, warp=warp)
    msg_path = os.path.join(output_dir, "telegram_message.txt")
    with open(msg_path, "w", encoding="utf-8") as fh:
        fh.write(message)

    sent = 0
    send_error = ""
    if args.send_telegram:
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
        try:
            sent = send_telegram(message, token, chat_id)
            log("Telegram: sent %d message(s)" % sent)
        except Exception as exc:
            send_error = redact(str(exc), token)
            log("Telegram: " + send_error)

    duration = round(time.time() - started, 1)
    summary = {"ok": True, "duration_s": duration, "funnel": funnel,
               "export": export, "telegram_sent": sent,
               "telegram_error": send_error,
               "warp": warp, "output_dir": output_dir,
               "message_file": msg_path}
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if (sent or not args.send_telegram) else 2


if __name__ == "__main__":
    sys.exit(main())
