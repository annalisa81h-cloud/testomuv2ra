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

Iran-reachability tuning after Van reported that none of the sent
configs worked from Iran: the Telegram message now starts with a
separate Iran-source section (CNT-Cafe, the Telegram channels and
Alirewa-top100), transport scoring strongly prefers Reality and
Trojan/TLS on 443 and heavily penalises Cloudflare-fronted
WS configs and plain Shadowsocks on random high ports, fresh
Telegram configs are boosted, slow/Cloudflare-fronted configs are
kept out of the top list when alternatives exist, and stage 1
reserves tunnel-test slots for Iran sources so big lists cannot
crowd them out. This improves the odds from Iran but cannot
guarantee connectivity, because the scan still runs on GitHub.

Iran reachability stage (approved by Van): after stage 3, the top
~30 candidates are TCP-tested from Iranian check-host.net nodes
(discovered via /nodes/hosts, known ir* nodes as fallback).
Configs reachable from Iran are marked 🇮🇷✅ and sorted first
within their tier; configs failing every Iranian node sink below
untested/unknown ones. Those nodes sit in Iranian datacenters,
not on a home connection, so 🇮🇷✅ raises the odds, it does not
guarantee a connection from Van's ISP. Hysteria2/UDP configs
cannot be TCP-tested and stay unknown, never demoted for it.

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
import ipaddress
import json
import os
import re
import sys
import threading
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
IRAN_TOP_N = 5          # Iran-source section shown first in Telegram
# Stage-1 tunnel slots reserved for Iran sources (CNT-Cafe,
# Telegram channels, Alirewa-top100) so big aggregator lists can
# never crowd them out of the cap. If Iran sources alone exceed
# the reserve, the remaining slots still go to other sources.
IRAN_STAGE1_RESERVE = 2000
TOP_MAX_PER_ASN = 2     # diversity cap in the Telegram top list
SLOW_MS = 800           # >800ms = slow: sinks below fast risky
TELEGRAM_LIMIT = 4096
# Iran reachability via check-host.net Iranian nodes. Kept small
# and polite: at most 30 host:port checks per run, <=5 at a time,
# spaced creations, hard 90s stage deadline, stop on HTTP 429.
IRAN_CHECK_MAX = 30
IRAN_CHECK_WORKERS = 5
IRAN_CHECK_DEADLINE_SECONDS = 90
IRAN_CHECK_POLL_TIMEOUT = 20    # per check, create + polling
IRAN_CHECK_POLL_INTERVAL = 2
IRAN_CHECK_CREATE_DELAY = 0.4   # seconds between check creations
IRAN_CHECK_MAX_NODES = 6
IRAN_CHECK_FALLBACK_NODES = (
    "ir1.node.check-host.net", "ir3.node.check-host.net",
    "ir4.node.check-host.net", "ir5.node.check-host.net",
    "ir6.node.check-host.net",
)
UDP_PROTOCOLS = ("hysteria2", "tuic", "wireguard")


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


# ---------------------------------------------------------------------------
# Iran reachability: source bonus, freshness, transport scoring
# ---------------------------------------------------------------------------
# Van is in Iran and reported that none of the configs sent from the
# GitHub scan worked there. The scan origin cannot change (GitHub),
# so ordering must favour what is likeliest to connect from Iran:
# Iran-audience sources, fresh Telegram configs, Reality and
# Trojan/TLS on 443. Cloudflare-fronted WS (workers.dev/pages.dev,
# Cloudflare IPs, or an unrelated SNI/Host front such as garmin.com)
# and plain Shadowsocks on random high ports are heavily penalised:
# they are exactly what filled the first top list and failed.

IRAN_SOURCE_BONUSES = {
    "CNT-Cafe": 50,        # tested from Iranian residential IP
    "Alirewa-top100": 40,  # curated Iran-audience top list
}
TELEGRAM_SOURCE_BONUS = 45  # fresh, Iran-audience channels
OTHER_SOURCE_BONUSES = {
    "morpheus-lite": 20,
    "Van-sub": 15,
    "Van-direct": 15,
    "Alirewa-full": 10,
}

# Cloudflare IPv4 ranges (public list) — a WS config whose server
# IP sits in one of these is Cloudflare-fronted even when its
# SNI/Host looks innocuous.
_CLOUDFLARE_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.159.0.0/16", "104.16.0.0/12",
    "172.64.0.0/13", "131.0.72.0/22",
))
_CLOUDFLARE_DOMAIN_SUFFIXES = (
    "workers.dev", "pages.dev", "trycloudflare.com",
    "cloudflare.com", "cloudflare.net", "cdn.cloudflare.net",
)


def config_source_label(cfg):
    return getattr(cfg, "source_label", "") or ""


def is_iran_source_label(label):
    return (label in IRAN_SOURCE_BONUSES
            or label.startswith("TG:"))


def is_iran_source(res):
    return is_iran_source_label(source_label(res))


def source_bonus(cfg):
    label = config_source_label(cfg)
    if label.startswith("TG:"):
        return TELEGRAM_SOURCE_BONUS
    if label in IRAN_SOURCE_BONUSES:
        return IRAN_SOURCE_BONUSES[label]
    return OTHER_SOURCE_BONUSES.get(label, 0)


def freshness_score(cfg):
    """Recency boost for Telegram channel configs. Links arrive
    newest-message-first, so source_position 0 is the freshest
    config of that channel; the boost decays with position."""
    if not config_source_label(cfg).startswith("TG:"):
        return 0
    position = getattr(cfg, "source_position", 0) or 0
    if position <= 0:
        return 24
    if position < 5:
        return 20
    if position < 15:
        return 14
    if position < 30:
        return 8
    if position < 60:
        return 4
    return 0


def _cfg_param(cfg, *keys):
    params = cfg.params or {}
    vmess = cfg.vmess or {}
    lowered = {str(k).lower(): v for k, v in vmess.items()}
    for key in keys:
        value = params.get(key)
        if value in (None, ""):
            value = lowered.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def config_transport(cfg):
    transport = _cfg_param(cfg, "type", "network", "net").lower()
    aliases = {"websocket": "ws", "splithttp": "xhttp",
               "http-upgrade": "httpupgrade"}
    return aliases.get(transport, transport or "tcp")


def config_security(cfg):
    security = _cfg_param(cfg, "security", "tls").lower()
    if security in ("1", "true", "yes"):
        return "tls"
    if security in ("0", "false", "no", "none"):
        return ""
    return security


def _domain_of(value):
    value = (value or "").strip().lower()
    value = value.split("://", 1)[-1].split("/", 1)[0]
    value = value.split("@")[-1].strip("[]")
    if value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    return value.rstrip(".")


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cloudflare_host(value):
    host = _domain_of(value)
    if not host:
        return False
    if any(host == suffix or host.endswith("." + suffix)
           for suffix in _CLOUDFLARE_DOMAIN_SUFFIXES):
        return True
    if _is_ip(host):
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(addr in net for net in _CLOUDFLARE_NETWORKS)
    return False


def _same_domain_family(a, b):
    """True when two domains share a registrable-looking suffix
    (cdn.example.com vs app.example.com), False for an unrelated
    front (garmin.com vs xx.jimobenpao.com)."""
    if not a or not b or _is_ip(a) or _is_ip(b):
        return False
    if a == b or a.endswith("." + b) or b.endswith("." + a):
        return True
    return a.split(".")[-2:] == b.split(".")[-2:]


def is_cloudflare_fronted(cfg):
    """WS-family config riding Cloudflare or an unrelated front.

    Detected via Cloudflare IPs/domains (workers.dev, pages.dev,
    trycloudflare.com, Cloudflare ranges) in the server host, SNI
    or Host header, or a WS SNI/Host that belongs to a completely
    different domain family than the server host (the garmin.com
    style fronting seen in Van's first result)."""
    transport = config_transport(cfg)
    if transport not in ("ws", "httpupgrade", "xhttp"):
        return False
    host = _domain_of(cfg.host)
    presented = [_domain_of(_cfg_param(cfg, "sni")),
                 _domain_of(_cfg_param(cfg, "host"))]
    presented = [d for d in presented if d]
    if _is_cloudflare_host(host):
        return True
    if any(_is_cloudflare_host(d) for d in presented):
        return True
    return any(not _same_domain_family(host, d) for d in presented)


def iran_reachability_score(cfg):
    """Transport score: higher = likelier to connect from Iran.

    Reality >>> Trojan/TLS:443 > Hysteria2 >> plain WS/SS.
    Cloudflare-fronted WS and plain Shadowsocks on random high
    ports sink far below everything else."""
    transport = config_transport(cfg)
    security = config_security(cfg)
    score = 0
    if security == "reality":
        score += 70
    elif cfg.protocol == "trojan":
        score += 45  # TLS by design
    elif security == "tls":
        score += 40
    elif cfg.protocol == "hysteria2":
        score += 30  # UDP/QUIC often passes where TCP is throttled
    elif cfg.protocol in ("vless", "vmess"):
        score -= 35  # no TLS/Reality wrapper at all
    if transport == "tcp":
        if security in ("reality", "tls") or cfg.protocol == "trojan":
            score += 10
    elif transport == "grpc":
        score += 15
    elif transport == "ws":
        score -= 15
    elif transport == "httpupgrade":
        score -= 20
    elif transport in ("xhttp", "kcp", "quic"):
        score -= 35
    if cfg.port == 443:
        score += 25
    elif cfg.port in (8443, 2053, 2083, 2087, 2096):
        score += 5
    elif cfg.port == 80:
        score -= 20
    else:
        score -= 20
    if cfg.protocol == "ss":
        # Plain Shadowsocks: easy to fingerprint, and on a random
        # high port it is exactly what failed Van from Iran.
        score -= 30
        if cfg.port > 10000:
            score -= 20
    if is_cloudflare_fronted(cfg):
        score -= 90
    return score


def candidate_score(res):
    """Final ordering score for a usable result: Iran source +
    fresh Telegram + Iran-friendly transport, minus a latency
    penalty (capped, so a slow Iran config can still beat a fast
    big-list one, but latency always matters)."""
    latency = res.latency_ms if res.latency_ms >= 0 else 1000
    return (source_bonus(res.config)
            + freshness_score(res.config)
            + iran_reachability_score(res.config)
            - min(latency, 1000) / 25.0)


def prepare_prioritized(tagged, max_per_host_port=3, log_fn=None):
    """Parse + dedup-first, keeping source priority on each config.

    Configs are ordered by (source priority, Iran-reachability)
    BEFORE dedup, so the per-host cap and duplicate slots keep the
    curated/Iran-friendly copy instead of a big-list copy."""
    log_fn = log_fn or log
    parsed = []
    unparsed = 0
    per_source_count = {}
    for idx, (link, label, priority) in enumerate(tagged):
        # Position within its own source. Telegram links arrive
        # newest-message-first, so position drives freshness_score.
        position = per_source_count.get(label, 0)
        per_source_count[label] = position + 1
        cfg = core.parse_config(link)
        if cfg is None:
            unparsed += 1
            continue
        cfg.source_label = label
        cfg.source_priority = priority
        cfg.source_index = idx
        cfg.source_position = position
        parsed.append(cfg)
    parsed.sort(key=lambda c: (
        c.source_priority,
        -(iran_reachability_score(c) + freshness_score(c)),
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
    """Tunnel-test order: curated sources first, then Iran-friendly
    transport + Telegram freshness, then fastest TCP."""
    return (min(source_priority(res), 5),
            -(iran_reachability_score(res.config)
              + freshness_score(res.config)),
            res.tcp_latency_ms if res.tcp_latency_ms >= 0 else 1e9)


def select_stage1(alive, cap=STAGE1_CAP,
                  iran_reserve=IRAN_STAGE1_RESERVE):
    """Pick stage-1 tunnel-test survivors with reserved Iran slots.

    Iran-source configs (CNT-Cafe, Telegram channels,
    Alirewa-top100) are guaranteed up to `iran_reserve` of the cap
    no matter how many big-list configs are TCP-alive, so every
    Iran config gets tunnel-tested unless Iran sources alone
    overflow the reserve. Leftover slots go to the best remaining
    configs, then to any Iran overflow."""
    if cap <= 0:
        return []
    ordered = sorted(alive, key=stage1_order_key)
    iran = [r for r in ordered if is_iran_source(r)]
    others = [r for r in ordered if not is_iran_source(r)]
    reserve = max(0, min(iran_reserve, cap))
    selected = iran[:reserve]
    selected += others[:cap - len(selected)]
    if len(selected) < cap:
        selected += iran[reserve:reserve + cap - len(selected)]
    chosen = {id(r) for r in selected}
    return [r for r in ordered if id(r) in chosen]


def stage3_order_key(res):
    """Clean-hunt order: non-hosting/proxy first (stage-1 ip-api
    flags), slow last, then Iran source/transport/freshness score,
    then latency."""
    latency = res.latency_ms if res.latency_ms >= 0 else 1e9
    return (bool(res.ip_risky), latency > SLOW_MS,
            -candidate_score(res), latency)


def order_stage3(candidates):
    return sorted(candidates, key=stage3_order_key)


# ---------------------------------------------------------------------------
# Iran reachability via check-host.net Iranian nodes
# ---------------------------------------------------------------------------
# After stage 3, the top candidates' server host:port is TCP-tested
# from check-host nodes inside Iran:
#   GET /nodes/hosts                      -> discover Iranian nodes
#   GET /check-tcp?host=<host:port>&node=<ir node>&node=...
#       -> {"ok": 1, "request_id": ..., "nodes": {...}}
#   GET /check-result/<request_id>
#       -> {node: [[seconds, address]]}      reachable
#          {node: [[null, "error text"]]}    unreachable
#          {node: null}                      still pending
# Parsing is defensive about every shape; any failure leaves the
# config "unknown" (no mark, no demotion) instead of killing it.
# The Iranian nodes are in datacenters, not on home connections,
# so this is a strong signal, not a guarantee for Van's ISP.

class IranRateLimited(Exception):
    """check-host answered 429: stop the whole Iran stage."""


def _is_iran_node_name(name):
    return bool(re.match(r"ir\d+\.node\.check-host\.net$",
                         (name or "").strip().lower()))


def _info_mentions_iran(info):
    """True when a node-info blob says Iran/IR anywhere inside
    (country_code fields, location lists like ["Iran", "Tehran"],
    nested dicts)."""
    if isinstance(info, dict):
        for key, value in info.items():
            key_l = str(key).lower()
            if key_l in ("country_code", "countrycode", "cc") \
                    and str(value).strip().upper() == "IR":
                return True
            if key_l == "country" \
                    and str(value).strip().lower() in ("ir", "iran"):
                return True
            if _info_mentions_iran(value):
                return True
        return False
    if isinstance(info, (list, tuple)):
        return any(_info_mentions_iran(v) for v in info)
    if isinstance(info, str):
        return info.strip().lower() in ("ir", "iran")
    return False


def parse_check_host_nodes(data):
    """Iranian node hostnames from a /nodes/hosts response.

    Accepts the documented {"nodes": {name: info}} shape plus
    list-shaped variants, filters to Iranian nodes (ir* name or
    Iran/IR in the info), sorts and caps the list."""
    raw = data.get("nodes", data) if isinstance(data, dict) else data
    found = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        items = []
        for entry in raw:
            if isinstance(entry, dict):
                name = (entry.get("host") or entry.get("name")
                        or entry.get("node") or "")
                items.append((name, entry))
            elif isinstance(entry, str):
                items.append((entry, {}))
    else:
        items = []
    for name, info in items:
        name = str(name or "").strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9.-]*$", name):
            continue
        if _is_iran_node_name(name) or _info_mentions_iran(info):
            if name not in found:
                found.append(name)
    return sorted(found)[:IRAN_CHECK_MAX_NODES]


def _check_host_get_json(path, opener, timeout):
    req = urllib.request.Request(
        "https://check-host.net" + path,
        headers={"Accept": "application/json",
                 "User-Agent": "muse-config-scan/1.0"})
    try:
        with opener(req, timeout=max(1, timeout)) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise IranRateLimited("check-host rate-limited (429)")
        raise


def discover_iran_nodes(opener=None, log_fn=None, timeout=10):
    """Current Iranian check-host nodes; known ir* fallback when
    discovery fails or returns nothing Iranian. A 429 propagates
    as IranRateLimited so the stage stops instead of hammering."""
    log_fn = log_fn or log
    opener = opener or urllib.request.urlopen
    try:
        data = _check_host_get_json("/nodes/hosts", opener, timeout)
        nodes = parse_check_host_nodes(data)
    except IranRateLimited:
        raise
    except Exception as exc:
        log_fn("Iran check: node discovery failed (%s), using "
               "known Iranian nodes" % type(exc).__name__)
        nodes = []
    if not nodes:
        nodes = list(IRAN_CHECK_FALLBACK_NODES)
    log_fn("Iran check: using %d Iranian check-host node(s): %s"
           % (len(nodes), ", ".join(nodes)))
    return nodes


def _node_result_state(value):
    """One node's check-result value -> True (reachable), False
    (unreachable) or None (pending/unknown). Handles the
    documented [[seconds, address]] / [[null, error]] / null
    shapes plus flat/dict/bool variants."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        if value.get("error"):
            return False
        for key in ("time", "seconds", "duration", "address", "ip"):
            if value.get(key) not in (None, ""):
                return True
        return None
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, (list, tuple)):
        if not value:
            return None
        # Flat [seconds, address] / [null, error].
        if not isinstance(value[0], (list, tuple, dict)):
            return value[0] is not None
        states = [_node_result_state(entry) for entry in value]
        if any(s is True for s in states):
            return True
        if any(s is False for s in states):
            return False
        return None
    return None


def parse_check_result(data, nodes=None):
    """{node: True/False/None} from a /check-result response."""
    if not isinstance(data, dict):
        return {}
    wanted = list(nodes) if nodes else list(data.keys())
    return {node: _node_result_state(data.get(node))
            for node in wanted}


class _CreateLimiter:
    """Spaces check creations at least `interval` seconds apart
    across worker threads (polite rate-limit behaviour)."""

    def __init__(self, interval, clock, sleep_fn):
        self.interval = max(0.0, interval)
        self.clock = clock
        self.sleep_fn = sleep_fn
        self.lock = threading.Lock()
        self.next_allowed = 0.0

    def wait(self, deadline):
        if not self.interval:
            return True
        with self.lock:
            now = self.clock()
            start = max(now, self.next_allowed)
            if start > deadline:
                return False
            self.next_allowed = start + self.interval
            delay = start - now
        if delay > 0:
            self.sleep_fn(delay)
        return self.clock() <= deadline


def check_host_tcp(host, port, nodes, opener=None, deadline=None,
                   clock=None, sleep_fn=None, limiter=None,
                   poll_timeout=IRAN_CHECK_POLL_TIMEOUT,
                   poll_interval=IRAN_CHECK_POLL_INTERVAL):
    """TCP-test host:port from Iranian nodes.

    Returns {"ok": n, "tested": n, "nodes": n} where tested counts
    only nodes that gave a definite answer, or None when the check
    could not run at all (unknown). Raises IranRateLimited on 429."""
    opener = opener or urllib.request.urlopen
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    started = clock()
    poll_deadline = started + poll_timeout
    if deadline is not None:
        poll_deadline = min(poll_deadline, deadline)
    if limiter is not None and not limiter.wait(poll_deadline):
        return None
    target = "[%s]:%d" % (host, port) if ":" in host \
        else "%s:%d" % (host, port)
    query = [("host", target)] + [("node", n) for n in nodes]
    path = "/check-tcp?" + urllib.parse.urlencode(query)
    try:
        created = _check_host_get_json(
            path, opener, min(10, max(1, poll_deadline - clock())))
    except IranRateLimited:
        raise
    except Exception:
        return None
    if not isinstance(created, dict) or not created.get("request_id"):
        return None
    request_id = str(created["request_id"])
    # The create response lists the nodes actually assigned.
    assigned = created.get("nodes")
    if isinstance(assigned, dict) and assigned:
        check_nodes = [n for n in nodes if n in assigned] \
            or list(assigned.keys())
    elif isinstance(assigned, (list, tuple)) and assigned:
        check_nodes = [str(n) for n in assigned]
    else:
        check_nodes = list(nodes)
    states = {n: None for n in check_nodes}
    while True:
        remaining = poll_deadline - clock()
        if remaining <= 0:
            break
        sleep_fn(min(poll_interval, remaining))
        if clock() > poll_deadline:
            break
        try:
            data = _check_host_get_json(
                "/check-result/" + urllib.parse.quote(request_id),
                opener, min(10, max(1, poll_deadline - clock())))
        except IranRateLimited:
            raise
        except Exception:
            break
        states = parse_check_result(data, check_nodes)
        if states and all(s is not None for s in states.values()):
            break
    tested = sum(1 for s in states.values() if s is not None)
    if not tested:
        return None
    return {"ok": sum(1 for s in states.values() if s is True),
            "tested": tested, "nodes": len(check_nodes)}


def iran_status(res):
    """'ok' reachable from Iran, 'fail' unreachable from every
    Iranian node that answered, else 'unknown' (untested, UDP,
    pending or check-host failure — never demoted)."""
    tested = getattr(res, "iran_tested", 0) or 0
    ok = getattr(res, "iran_ok", 0) or 0
    if tested and ok:
        return "ok"
    if tested and not ok:
        return "fail"
    return "unknown"


def iran_rank(res):
    return {"ok": 0, "unknown": 1, "fail": 2}[iran_status(res)]


def select_iran_check_candidates(clean, risky, limit=IRAN_CHECK_MAX):
    """Top candidates to Iran-test, mirroring what the Telegram
    message will show: Iran-section picks, clean picks, risky
    picks, then the best remaining usable. Deduped by host:port;
    UDP configs (Hysteria2) are skipped — TCP cannot test them."""
    usable = sort_usable(list(clean) + list(risky))
    iran_items = [r for r in usable if is_iran_source(r)]
    pools = []
    for items, cap in ((iran_items, IRAN_TOP_N),
                       (list(clean), TOP_N), (list(risky), TOP_N)):
        shown, _hidden = select_top(items, limit=cap)
        pools.extend(shown)
    pools.extend(usable)
    candidates, seen = [], set()
    for res in pools:
        if len(candidates) >= limit:
            break
        if res.config.protocol in UDP_PROTOCOLS:
            continue
        key = (res.config.host.lower(), res.config.port)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(res)
    return candidates


def annotate_iran_reachability(clean, risky, opener=None,
                               log_fn=None, clock=None, sleep_fn=None,
                               nodes=None,
                               deadline_seconds=IRAN_CHECK_DEADLINE_SECONDS,
                               max_checks=IRAN_CHECK_MAX,
                               workers=IRAN_CHECK_WORKERS,
                               create_delay=IRAN_CHECK_CREATE_DELAY,
                               poll_timeout=IRAN_CHECK_POLL_TIMEOUT,
                               poll_interval=IRAN_CHECK_POLL_INTERVAL):
    """Run the Iran stage over the top candidates and stamp
    iran_ok/iran_tested on every usable result sharing the tested
    host:port. Failures stay unknown. Returns a stats dict."""
    log_fn = log_fn or log
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    usable = list(clean) + list(risky)
    for res in usable:
        res.iran_ok = 0
        res.iran_tested = 0
    stats = {"checked": 0, "reachable": 0, "unreachable": 0,
             "unknown": 0, "nodes": 0, "rate_limited": False}
    candidates = select_iran_check_candidates(clean, risky,
                                              limit=max_checks)
    if not candidates:
        return stats
    deadline = clock() + deadline_seconds
    if nodes is None:
        try:
            nodes = discover_iran_nodes(opener=opener, log_fn=log_fn)
        except IranRateLimited:
            stats["rate_limited"] = True
            stats["unknown"] = len(candidates)
            log_fn("Iran check: check-host rate-limited (429) at "
                   "node discovery; skipping Iran stage.")
            return stats
    stats["nodes"] = len(nodes)
    limiter = _CreateLimiter(create_delay, clock, sleep_fn)
    stop = threading.Event()

    def run_one(res):
        if stop.is_set() or clock() > deadline:
            return res, None
        try:
            outcome = check_host_tcp(
                res.config.host, res.config.port, nodes,
                opener=opener, deadline=deadline, clock=clock,
                sleep_fn=sleep_fn, limiter=limiter,
                poll_timeout=poll_timeout, poll_interval=poll_interval)
        except IranRateLimited:
            stop.set()
            raise
        return res, outcome

    outcomes = {}
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futures = {pool.submit(run_one, r): r for r in candidates}
        for fut in as_completed(futures):
            try:
                res, outcome = fut.result()
            except IranRateLimited:
                stats["rate_limited"] = True
                continue
            except Exception:
                continue
            outcomes[(res.config.host.lower(), res.config.port)] = outcome
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for res in usable:
        outcome = outcomes.get((res.config.host.lower(),
                                res.config.port))
        if outcome:
            res.iran_ok = outcome["ok"]
            res.iran_tested = outcome["tested"]
    for res in candidates:
        outcome = outcomes.get((res.config.host.lower(),
                                res.config.port))
        if outcome:
            stats["checked"] += 1
            if outcome["ok"]:
                stats["reachable"] += 1
            else:
                stats["unreachable"] += 1
        else:
            stats["unknown"] += 1
    log_fn("Iran check: %d host:port tested from %d Iranian "
           "node(s): %d reachable, %d unreachable, %d unknown%s"
           % (stats["checked"], stats["nodes"], stats["reachable"],
              stats["unreachable"], stats["unknown"],
              " (stopped: 429 rate-limit)" if stats["rate_limited"]
              else ""))
    return stats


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
    """Clean first, slow always last; inside a tier, configs
    proven reachable from Iranian check-host nodes come first and
    configs that failed every Iranian node sink below unknown/
    untested ones (UDP configs stay unknown, never demoted).
    Then the Iran candidate score (source + freshness + transport
    - latency) decides, so an Iran-source Trojan can outrank a
    faster big-list config and Cloudflare-fronted WS sinks."""
    return sorted(results, key=lambda r: (
        usable_tier(r),
        iran_rank(r),
        -candidate_score(r),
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


def is_top_penalised(res):
    """Kept out of the Telegram top list when alternatives exist:
    slow (>800ms), Cloudflare-fronted WS, or proven unreachable
    from every Iranian check-host node that answered. Still
    exported to the output files."""
    return (usable_tier(res) == 2
            or is_cloudflare_fronted(res.config)
            or iran_status(res) == "fail")


def select_top(items, limit=TOP_N, max_per_asn=TOP_MAX_PER_ASN):
    """Diversified top list from usable results.

    Dedups by exit IP, caps each exit ASN/org+country at
    max_per_asn, and keeps penalised configs (slow >800ms or
    Cloudflare-fronted WS) out of the top when at least 3 good
    alternatives exist. With fewer alternatives they only fill
    the tail up to 3 shown, after every good config. Returns
    (shown, hidden_count)."""
    ordered = sort_usable(items)
    seen_ips = set()
    per_asn = {}
    good, penalised = [], []
    for res in ordered:
        if res.exit_ip:
            if res.exit_ip in seen_ips:
                continue
            seen_ips.add(res.exit_ip)
        key = asn_key(res)
        if per_asn.get(key, 0) >= max_per_asn:
            continue
        per_asn[key] = per_asn.get(key, 0) + 1
        if is_top_penalised(res):
            penalised.append(res)
        else:
            good.append(res)
    shown = good[:limit]
    if len(shown) < 3:
        shown += penalised[:min(limit, 3) - len(shown)]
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


def format_section(title, items, empty_text, limit=TOP_N,
                   preselected=None, hidden_count=None,
                   hidden_text=None):
    lines = [title]
    if preselected is None:
        if not items:
            lines.append(empty_text)
            return lines
        shown, hidden = select_top(items, limit=limit)
    else:
        shown = preselected
        hidden = hidden_count or 0
        if not shown:
            lines.append(empty_text)
            return lines
    for i, res in enumerate(shown, 1):
        label = source_label(res)
        tag = " [%s]" % label if label else ""
        marks = ""
        status = iran_status(res)
        if status == "ok":
            marks += " 🇮🇷✅ (%d/%d نود ایران)" % (
                res.iran_ok, res.iran_tested)
        elif status == "fail":
            marks += " 🇮🇷❌ (0/%d نود ایران)" % res.iran_tested
        if usable_tier(res) == 2:
            marks += " 🐌"
        if is_cloudflare_fronted(res.config):
            marks += " ☁️WS"
        lines.append("%d. %s — %s %s — %.0fms%s%s" % (
            i, config_name(res), flag(res.country), res.country or "?",
            res.latency_ms if res.latency_ms >= 0 else -1, tag, marks))
        lines.append(res.config.raw)
    if hidden:
        lines.append(hidden_text or (
            "… و %d تای دیگه (کندها، کلادفلر/WSها، اونایی که از "
            "ایران وصل نشدن و تکراری‌های هم‌ارائه‌دهنده از لیست "
            "برتر حذف شدن؛ همه توی فایل خروجی هستن)" % hidden))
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
    """Iran-source section first (likeliest to connect from Iran),
    then remaining clean, then remaining usable/risky — each in
    Van's format: ordered name + country + latency + raw link.
    Configs shown in the Iran section are not repeated below."""
    lines = [
        "🔎 نتیجه اسکن کانفیگ — %s (تهران)" % when,
        "قیف: %d گرفته شد ← %d بعد از حذف تکراری ← %d سالم ← "
        "%d کشور Muse ← %d یوزبل (%d کلین، %d ریسکی)" % (
            funnel["fetched"], funnel["after_dedup"], funnel["working"],
            funnel["muse_country"], funnel["usable"], funnel["clean"],
            funnel["risky"]),
        "",
    ]
    usable = sort_usable(list(clean) + list(risky))
    iran_items = [r for r in usable if is_iran_source(r)]
    iran_shown, iran_hidden = select_top(iran_items, limit=IRAN_TOP_N)
    shown_ids = {id(r) for r in iran_shown}
    clean_rest = [r for r in clean if id(r) not in shown_ids]
    risky_rest = [r for r in risky if id(r) not in shown_ids]
    lines += format_section(
        "🇮🇷 اول اینا رو امتحان کن (منابع ایران — CNT-Cafe، "
        "کانال‌های تلگرام، Alirewa):",
        iran_items,
        "از منابع ایران یوزبلی پیدا نشد؛ بخش‌های بعدی رو امتحان کن.",
        preselected=iran_shown, hidden_count=iran_hidden,
        hidden_text=("… و %d تای دیگه از منابع ایران هستن "
                     "(بعضی‌هاشون پایین‌تر یا توی فایل خروجی‌ان)"
                     % iran_hidden) if iran_hidden else None)
    lines.append("")
    lines += format_section(
        "✅ کلین‌ها (به ترتیب بهترین):", clean_rest,
        "کلین دیگه‌ای بیرون بخش ایران نیست." if clean else
        "کلینی پیدا نشد ❌ این اسکن هیچ کانفیگ تمیزی نداشت. "
        "اسکن بعدی گسترده‌تر می‌گرده؛ وارپ رو هم امتحان کن "
        "(راهنما توی README ریپو).")
    lines.append("")
    lines += format_section(
        "⚠️ یوزبل‌ها (ریسکی — آی‌پی دیتاسنتری، ممکنه something went wrong بدن):",
        risky_rest,
        "یوزبل ریسکی دیگه‌ای بیرون بخش ایران نیست." if risky else
        "یوزبل ریسکی هم پیدا نشد.")
    lines += warp_section(warp)
    lines.append("")
    lines.append(
        "نکته: اسکن از سرورهای GitHub انجام شده، نه از اینترنت ایران؛ "
        "وصل شدن از ایران تضمینی نیست، ولی بخش 🇮🇷 منابع ایران "
        "بیشترین شانس اتصال از ایران رو داره؛ به ترتیب از بالا "
        "امتحانشون کن. 🇮🇷✅ یعنی از سرورهای داخل ایران وصل شد "
        "(دیتاسنتر، نه اینترنت خونگی، ولی شانسش بالاست) و 🇮🇷❌ "
        "یعنی از هیچ‌کدوم از نودهای ایران وصل نشد. توی v2rayN "
        "حالت TUN و Routing روی Global باشه. برچسب داخل [] منبع "
        "کانفیگه؛ CNT-Cafe از ایران تست شده و TG یعنی کانال "
        "تلگرام. 🐌 یعنی کند و ☁️WS یعنی پشت کلادفلر/WS.")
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
              "clean": 0, "risky": 0, "iran_checked": 0,
              "iran_reachable": 0, "iran_unreachable": 0,
              "iran_unknown": 0, "iran_nodes": 0}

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
        "prioritised (%d Iran-source configs in reserved slots; "
        "Reality/Trojan/TLS:443 first, Cloudflare-WS last)"
        % (len(alive), len(tcp), len(selected),
           sum(1 for r in selected if is_iran_source(r))))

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

    # Iran reachability: TCP-test the top candidates from Iranian
    # check-host nodes, then re-sort so 🇮🇷✅ configs lead their
    # tier and 🇮🇷❌ configs sink below unknowns. Bounded by the
    # stage deadline and the overall run deadline; any failure
    # just leaves configs unknown.
    iran_stats = {"checked": 0, "reachable": 0, "unreachable": 0,
                  "unknown": 0, "nodes": 0, "rate_limited": False}
    remaining = deadline - time.time()
    if usable and remaining > 5:
        iran_stats = annotate_iran_reachability(
            clean, risky,
            deadline_seconds=min(IRAN_CHECK_DEADLINE_SECONDS,
                                 remaining))
        usable = sort_usable(usable)
        clean = [r for r in usable if core.is_clean_result(r)]
        risky = [r for r in usable if not core.is_clean_result(r)]
    funnel["iran_checked"] = iran_stats["checked"]
    funnel["iran_reachable"] = iran_stats["reachable"]
    funnel["iran_unreachable"] = iran_stats["unreachable"]
    funnel["iran_unknown"] = iran_stats["unknown"]
    funnel["iran_nodes"] = iran_stats["nodes"]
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
               "iran_check": iran_stats,
               "warp": warp, "output_dir": output_dir,
               "message_file": msg_path}
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if (sent or not args.send_telegram) else 2


if __name__ == "__main__":
    sys.exit(main())
