#!/usr/bin/env python3
"""Daily Iran-focused config scan for GitHub Actions.

The scan runs on a GitHub runner, not on the user's system and not
on Muse's server. The workflow attempts four times an hour but
the schedule guard dedupes full scans to roughly one per 20h
(manual runs and SCAN_VERSION bumps always run). It fetches 129
preset sources, builds the full country/type catalog, checks which
configs actually open a tunnel, measures bounded download speed
and sustained usability through finalist tunnels, and publishes
latest_top10.json/txt, latest_by_country.json and subs/.

Selection deliberately does NOT test Muse endpoints and does NOT
apply a Muse launch-country gate. Iran probing inside the scan
is budget-0 in main() (the Globalping/check-host code is dormant);
ranking is plain TCP+TLS shape first, then measured quality/speed.
Real Iran evidence comes from the bot's personal browser test.

The Telegram message reports stage counts and attaches a
collapsible bottom reply-keyboard.
GitHub Actions cannot answer Telegram button presses by itself;
telegram_webhook/worker.js is the small deployable handler that
reads latest_top10.json from the private repo and sends the latest
stored configs when the button is pressed. Pressing the button does
not start a new scan.

Secrets come only from environment variables / GitHub Secrets:
TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID. They are never printed.

Usage: python3 run_scan.py [--send-telegram] [--output-dir output]
Stdlib only.
"""
import argparse
import base64
import bisect
import socket
import subprocess
import datetime
import gzip
import hashlib
import hmac
import html
import inspect
import ipaddress
import json
import math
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
# Bump when probe/selection behaviour changes: the schedule guard
# always runs once after a version change, then dedupes extra
# schedule/dispatch attempts for roughly an hour.
SCAN_VERSION = "2026-12-29-dns-multi-ip-v1"

# Caps sized for GitHub Actions: TCP-check everything (cheap), then
# spend the tunnel budget on prioritised survivors. Target total
# run < ~10 minutes; DEADLINE_SECONDS is the hard guard (job
# timeout is 25 minutes). Stage sub-deadlines keep a slow stage 1
# from starving the stage-3 clean hunt.
TCP_CONCURRENCY = 2000
TCP_TIMEOUT = 0.8
TCP_DEADLINE_SECONDS = 390  # fetch+geo+parse+TCP done by ~6.5m
TUNNEL_WORKERS = 120
STAGE1_TUNNEL_TIMEOUT = 4
STAGE3_TUNNEL_TIMEOUT = 10
STAGE1_CAP = 12000      # prioritised cap: plain/TG/diverse first
# 2026-12-26 run: tunnel-testing 24.9k took the full 12m and
# left only ~5m for Iran probing (37/100 tested). Plain shapes
# are ordered first, so a 10m tunnel cap loses no plain configs
# and buys Iran-probe time, which is the binding constraint.
# Tunnel stage ends by ~8m, not 9m: plain shapes are ordered
# first, so the last tunnel minute mostly tested non-plain tail
# configs, while speed/deep (the ranking evidence that decides
# the shown lists) was squeezed into ~60s and deep-tested only
# 60 configs. Quality evidence beats catalog alive count.
STAGE1_DEADLINE_SECONDS = 570  # tunnel stage ends by ~9.5m
FINALIST_CAP = 60       # legacy first-batch size / compatibility
QUALIFICATION_POOL_CAP = 100000  # ALL foreign-passed configs
QUALIFICATION_BATCH_SIZE = 160  # speed-test batch size
QUALIFICATION_TARGET = 120  # qualified pool for top50+countries
QUALIFICATION_PLAIN_TARGET = 40  # plain qualified before stopping
QUALIFICATION_RESERVE_SECONDS = 180  # speed/deep+save reserve
SOURCE_STAGE1_MIN = 40  # reserved tunnel slots per source, if alive
SPEED_WORKERS = 60
SPEED_TIMEOUT = 6
# 1MB, not 256KB: a 256KB burst is mostly slow-start/TTFB noise
# and ranked configs that collapsed under real use as "fast".
# A stall still returns a partial rate over the 6s window.
SPEED_MAX_BYTES = 1024 * 1024
SPEED_RETRY_MAX_BYTES = 512 * 1024
SPEED_RETRY_TIMEOUT = 5
SPEED_RETRY_CAP = 40
SPEED_DEADLINE_SECONDS = 180
DEADLINE_SECONDS = 13 * 60  # hard cap: completeness first
TOP_N = 10
IRAN_TOP100 = 200       # Iran ping on 200 best speed-passed (reach 50 qualified)
IRAN_RESERVE_SECONDS = 45  # save/telegram reserve (no Iran probing)
IRAN_TOP_N = 5          # Iran-source section shown first in Telegram
# Stage-1 tunnel slots reserved for Iran sources (CNT-Cafe,
# Telegram channels, Alirewa-top100) so big aggregator lists can
# never crowd them out of the cap. If Iran sources alone exceed
# the reserve, the remaining slots still go to other sources.
IRAN_STAGE1_RESERVE = 2000
TOP_MAX_PER_ASN = 2     # diversity cap in the Telegram top list
SLOW_MS = 800           # >800ms = slow: sinks below fast risky
TELEGRAM_LIMIT = 4096
# Iran reachability via check-host.net Iranian nodes. This is the
# secondary signal: check-host's unpublished limit is strict from
# shared GitHub runner IPs (often limit_exceeded after 2-3 rapid
# creations), so creations are serial and widely spaced, at most
# 40 host:port checks per run (the 6s create spacing inside the
# 180s deadline caps that at ~30 in practice), stopping
# immediately on a limit response. Globalping runs first.
# NOTE: main() currently passes iran_max=0 (pivot: alive =
# tunnel works, no Iran probing in the scan), so these budgets
# are dormant ceilings, not current spend.
IRAN_CHECK_MAX = 40
IRAN_CHECK_BATCH_SIZE = 10
IRAN_CHECK_WORKERS = 1
IRAN_CHECK_DEADLINE_SECONDS = 180
IRAN_CHECK_POLL_TIMEOUT = 20    # per check, create + polling
IRAN_CHECK_POLL_INTERVAL = 2
IRAN_CHECK_CREATE_DELAY = 6    # seconds between check creations
IRAN_CHECK_MAX_NODES = 6
IRAN_CHECK_FALLBACK_NODES = (
    "ir1.node.check-host.net", "ir3.node.check-host.net",
    "ir4.node.check-host.net", "ir5.node.check-host.net",
    "ir6.node.check-host.net",
)
UDP_PROTOCOLS = ("hysteria2", "tuic", "wireguard")
# Iran eyeball/home-network probes via Globalping (no auth needed;
# 250 tests/hour/IP unauthenticated, one test = one probe). Dormant
# budget ceiling if re-enabled in main(): 70 candidates x 3 probes
# = 210 TCP tests + 12 x 3 TLS tests = 246 < 250/hr (eyeball->any
# retries only fire on 422/no-probes, which spend no probe tests).
# GLOBALPING_TOKEN, if set in the environment, only authenticates
# requests; nothing raises these caps, and the workflow does not
# pass the secret. Iran has only a small probe pool, so
# concurrency/creation rate are deliberately low. NOTE:
# per-location limit and the global limit are mutually exclusive
# in the API; sending both is a 400.
GLOBALPING_MAX = 70
GLOBALPING_BATCH_SIZE = 25
GLOBALPING_PROBES = 3  # 70x3 TCP + 12x3 TLS = 246 < 250/hr unauth
GLOBALPING_TLS_MAX = 12
GLOBALPING_TLS_PROBES = 3
TOP_MAX_NON_PLAIN = 10    # no hard cap: plain first, tier-2 fills to 10
POOL_TTL_HOURS = 72       # accumulate qualified toward 50       # rolling qualified pool lifetime
POOL_MAX = 500
SPEED_POOL_MAX = 500      # speed-passed pool for bot self-test
TOP50_N = 50              # configs delivered by «۵۰ کانفیگ» button
MIN_SPEED_MBPS = 0.5      # drop very slow when alternatives exist
# Real-usability deep test (2026-12-26: 4/7 pinged, none loaded
# YouTube, speeds low): top candidates get YouTube/HTTPS real
# delay + a sustained download (up to 10MB in an 8s window;
# slow configs return a partial rate) through the tunnel.
# Burst speed no longer decides the shown lists. Caps are
# time-boxed in qualify_candidates/main, so raising them only
# spends time the tunnel stage actually saved.
DEEP_TEST_MAX = 200
SPEED_PHASE_MAX = 600  # speed-test cap before deep (time-boxed)
DEEP_TEST_BYTES = 10 * 1024 * 1024
DEEP_WORKERS = 40
DEEP_TIMEOUT_SECONDS = 8       # sustained-download window
DEEP_PROBE_TIMEOUT_SECONDS = 6  # per generate_204 probe
# Seconds reserved at the end of qualification for the deep
# phase; the speed phase must stop this early or it eats deep.
DEEP_RESERVE_SECONDS = 75
PREFERRED_SPEED_MBPS = 5.0   # sustained; preferred for shown lists
FLOOR_SPEED_MBPS = 2.0       # sustained floor when alternatives exist
EVIDENCE_CACHE_HOURS = 12
TOP_MAX_REALITY_TCP = 2
TOP_MAX_REALITY = 2       # any Reality transport
TOP_MAX_WS = 4            # WS-family share of shown list
TOP_MAX_GRPC = 2
TOP_MAX_TLS_TRANSPORT = 6  # ws/grpc/httpupgrade/xhttp combined
TOP_MAX_PATTERN_BUCKET = 4  # same transport+security+host-type+port-class
# 8 workers x ~35s poll: a 20-candidate batch finishes in ~3
# rounds inside the 90s batch deadline (3 workers needed 7).
GLOBALPING_WORKERS = 8
GLOBALPING_DEADLINE_SECONDS = 90
GLOBALPING_TLS_DEADLINE_SECONDS = 45  # corroboration, not a full batch
GLOBALPING_POLL_TIMEOUT = 35    # per measurement, create + polling
GLOBALPING_POLL_INTERVAL = 1.5  # API allows 2 GET/s per measurement
GLOBALPING_CREATE_DELAY = 0.4   # seconds between creations
# Third Iran-evidence provider: check-host.one documented JSON API
# (no key; ~20 checks/min and ~200/day per client). Its Iran
# servers include eyeball and datacenter networks. Budget is tiny
# (12 checks/run; the scan is daily-guarded, so ~12/day, far under
# the daily cap -- do not re-enable hourly at this cap: 12x24=288
# would exceed it); used to rescue candidates Globalping/
# check-host left weak or unknown. Dormant: main() passes cho_max=0.
# Only host:port is sent, never config credentials.
CHECKHOST_ONE_MAX = 12
CHECKHOST_ONE_PROBES = 5
CHECKHOST_ONE_CREATE_DELAY = 3.5
CHECKHOST_ONE_DEADLINE_SECONDS = 60
CHECKHOST_ONE_POLL_TIMEOUT = 25
CHECKHOST_ONE_POLL_INTERVAL = 1.5
GLOBALPING_MAGIC = "IR+eyeball-network"
# Memory between scans: state.json in the repo root, committed back
# by the workflow (contents: write). Without the updated workflow
# the file simply does not persist and every run sends the full
# list again — backward compatible, never fatal.
STATE_FILENAME = "state.json"
STATE_MAX_AGE_DAYS = 7
STATE_TOP_ALWAYS = 3   # legacy state helper compatibility
LATEST_TOP10_JSON = "latest_top10.json"
LATEST_BY_COUNTRY_JSON = "latest_by_country.json"
LATEST_SPEED_POOL_JSON = "latest_speed_pool.json"
# Country selection buckets (exit-IP country). Up to 10 strictly
# qualified plain-first configs each; never padded with weak ones.
COUNTRY_CODES = ("US", "GB", "DE", "FR", "FI", "NL",
                 "CA", "SE", "CH", "TR")
COUNTRY_TARGET_PER_COUNTRY = 10   # qualification coverage goal
COUNTRY_TARGET_COUNTRIES = 10     # ...for at least this many
LATEST_TOP10_TXT = "latest_top10.txt"
TOP10_CALLBACK_DATA = "top10"
TOP10_BUTTON_TEXT = "ساب همه کانفیگ‌ها"
PROXY_BUTTON_TEXT = "پروکسی"
COUNTRIES_BUTTON_TEXT = "کشورها"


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
# Telegram channel sources (public web preview, latest messages)
# ---------------------------------------------------------------------------
# Van asked for these channels' latest messages as config sources.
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
# Extra channels (improvement 4), priority below Van's three.
# Chosen from active Telegram-V2Ray collector projects that scrape
# t.me/s/<channel> previews (MhdiTaheri/V2rayCollector_Py and
# TelegramV2rayCollector channel lists, checked 2026-12-25):
# v2ray_outlineir, free4allVPN, VlessConfig, configV2rayForFree,
# proxystore11, DailyV2RY and foxrayiran all appear there as
# config channels. Live activity was NOT verified from Muse's
# server; a channel whose preview is disabled or dead is skipped
# gracefully by fetch_telegram_channel.
EXTRA_TELEGRAM_CHANNELS = (
    "v2ray_outlineir", "free4allVPN", "VlessConfig",
    "configV2rayForFree", "proxystore11", "DailyV2RY", "foxrayiran",
    # Verified 2026-12-26 via t.me/s previews (config links counted):
    "MTproxy22_v2ray", "FarazV2ray", "FreakConfig", "axproxy",
    "meliproxyy", "surfboardv2ray", "oneclickvpnkeys", "CAA_V2ray",
    "persianvpnhub", "mtproxy_lists", "VPNBaz", "free1_vpn",
    "V2ray1_Ng",
    # Verified 2026-12-26 via t.me/s previews, actual scanner
    # fetch of latest 150 messages (config links counted):
    # prrofile_purple 742, VmessProtocol 381, v2rayngvpn 178,
    # configV2rayNG 174, PrivateVPNs 142, DirectVPN 142 (no
    # overlap with PrivateVPNs), abc_vpn_configs 116, CNTCafe 69
    # (CNT-Cafe's channel; latest post 2026-11-28), EliV2ray 60,
    # freeland8 34. Rejected after fetch-check: MsV2ray/beiten/
    # vpnmasi (0 configs in 150 msgs), ServerNett 1, FOX_VPN66 2,
    # DigiV2ray 3, FreeVlessVpn/vmessiran/Awlix_ir (<=13), and
    # stale/preview-disabled v2rayng_fa2, V2rayNGvpni, God_CONFIG,
    # iSegaro, mahsaamoon1, beta_v2ray, v2rayng_org,
    # V2Ray_FreedomIran, V2RayOxygen, V2pedia, Shadowlinkserverr.
    "prrofile_purple", "VmessProtocol", "v2rayngvpn",
    "configV2rayNG", "PrivateVPNs", "DirectVPN",
    "abc_vpn_configs", "CNTCafe", "EliV2ray", "freeland8",
)
# Depth vs fetch budget (round-4 audit): 33 channels paging
# sequentially inside the 90s fetch deadline, 48 workers shared
# with 92 subscriptions. Van's 3 primary channels keep 150
# messages (~8 preview pages); the 30 extra channels get 100
# (~5 pages) -- configs older than that are mostly stale, and
# the saved pages keep subscription fetches from queueing
# behind 30 deep channel crawls. Freshness scoring already
# decays to 0 past position 60, so depth past ~100 mainly fed
# the catalog/TCP stage, not the shown lists.
TELEGRAM_MESSAGES_PER_CHANNEL = 500
TELEGRAM_EXTRA_MESSAGES_PER_CHANNEL = 300
TELEGRAM_MAX_PAGES = 25      # ~20 messages/page -> 500 needs 25 pages
TELEGRAM_FETCH_TIMEOUT = 15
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
                           opener=None, log_fn=None, deadline=None):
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
        # Per-page TOTAL budget, also bounded by the scan fetch
        # deadline: 8 pages x a per-recv 8s timeout with a 16MB
        # slow-drip body could otherwise run for many minutes in
        # a background thread past the 90s fetch deadline.
        page_timeout = TELEGRAM_FETCH_TIMEOUT
        if deadline is not None:
            page_timeout = min(page_timeout, deadline - time.time())
            if page_timeout <= 0:
                break
        try:
            with open_fn(req, timeout=page_timeout) as resp:
                page_html = core.read_bounded(
                    resp, time.time() + page_timeout,
                    32 * 1024 * 1024).decode("utf-8", "replace")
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


def _source_id(label, url):
    """Stable unique ID for one configured source entry.

    Labels alone are not unique (all 15 preset subscriptions share
    "Van-sub"), so quotas/statistics key on this ID instead.
    """
    if url is None:
        return label + ":direct"
    parsed = urllib.parse.urlsplit(url)
    path = urllib.parse.unquote(parsed.path).strip("/")
    return "%s:%s/%s" % (label, parsed.netloc, path)


def ordered_preset_sources():
    """[(priority, short_label, url_or_None, unique_source_id)].

    Every configured source is returned exactly once: CNT-Cafe,
    3 primary + 30 extra Telegram channels, Alirewa top/full,
    morpheus-lite, all 15 PRESET_SOURCES, the 20 PRESET_CONFIGS as
    one direct source, and every remaining EXTRA_FREE_SOURCES entry
    (127 sources total: 93 subscription URLs + 33 Telegram
    channels + 1 direct).
    """
    out = []

    def add(priority, label, entry):
        if entry:
            out.append((priority, label, entry[1],
                        _source_id(entry[0], entry[1])))

    add(0, "CNT-Cafe", _extra_source("CNT-Cafe"))
    for channel in TELEGRAM_CHANNELS:
        url = "https://t.me/s/" + channel
        out.append((1, "TG:" + channel, url, _source_id("TG", url)))
    add(1, "Alirewa-top100", _extra_source("Alirewa/V2ray-Configs (top"))
    for channel in EXTRA_TELEGRAM_CHANNELS:
        url = "https://t.me/s/" + channel
        out.append((1, "TG:" + channel, url, _source_id("TG", url)))
    add(2, "morpheus-lite", _extra_source("morpheusadam"))
    for url in core.PRESET_SOURCES:
        out.append((3, "Van-sub", url, _source_id("Van-sub", url)))
    out.append((3, "Van-direct", None, "Van-direct:direct"))
    add(4, "Alirewa-full", _extra_source("Alirewa/V2ray-Configs (full"))
    used = {url for _p, _l, url, _sid in out if url}
    # Priority by short label for the 2026-12-26 expansion: small
    # curated/tested/Iran-verified lists rank with morpheus-lite
    # (2) or Van's subs (3) so their copy wins dedup and stage-1
    # ordering over big-aggregator copies of the same config;
    # big aggregators stay 4-5 and cannot crowd out curated ones
    # (per-source stage-1 quotas also still apply).
    label_priority = {
        "CAA-iran-verified": 2, "morpheus-verified": 2,
        "morpheus-verified-iran": 2, "morpheus-top": 2,
        "lagzian-SS-Collector": 3, "PSG-mix": 3, "Matin-super": 3,
        "morpheus-iran": 3, "Kolandone-lite": 3,
        "CAA-all": 4, "MhdiTaheri-mix": 4, "Matin-all": 4,
        "mohammadaz2": 4, "vorz1k": 4, "miladtahanian": 4,
        "taheri79-mix": 4,
        "Surfboard-mixed": 5, "kort0881-trojan": 5,
        "DukeMehdi-all": 1,  # میلاد: mostly pinged (2026-12-29)
        "sakha1370-iran-top100": 2, "sakha1370-iran-verified": 2,
    }
    for name, url in core.EXTRA_FREE_SOURCES:
        if url not in used:
            short = name.split("/")[0].split(" (")[0]
            if short in label_priority:
                prio = label_priority[short]
            elif "barry-far" in name or "MahanKenway" in name:
                prio = 3
            elif "0xRadikal" in name:
                prio = 4
            else:
                prio = 5
            out.append((prio, short, url, _source_id(name, url)))
    return out


FETCH_DEADLINE_SECONDS = 180
FETCH_WORKERS = 129  # every source starts at once; none queues
# Per-subscription TOTAL fetch budget (connect+body). Mocked
# timing simulation (126 sources, FIFO 48 workers): typical
# GitHub-runner latencies finish in ~13s, a slow scenario ~22s,
# a bad one ~38s, and even every subscription timing out at
# 10s with every Telegram channel taking 8 pages x 8s finishes
# in ~70s -- 90s/48 workers is realistic PROVIDED each fetch is
# total-time bounded (see core.read_bounded).
FETCH_SOURCE_TIMEOUT = 60


def _accepts_kw(fn, name):
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD
        for p in params.values())


def _fetch_failure_logged(lines):
    """True when a source's captured fetch log shows a failure
    (HTTP error, network error, disabled Telegram preview), as
    opposed to a successful fetch that simply held no configs.
    collect_links/fetch_telegram_channel report failures only
    via their log callback, so health classification reads it."""
    markers = ("fetch failed", "HTTP ", "no web-preview",
               ": failed (")
    return any(any(m in line for m in markers) for line in lines)


def fetch_prioritized_links(collect_fn=None, log_fn=None,
                            telegram_fn=None, deadline=None,
                            health_out=None):
    """Fetch every preset source; return
    [(link, label, priority, source_id)] in priority order.
    Sources fetch in parallel, order preserved.

    When health_out is a dict it is filled per source_id with
    {label, priority, status, count}: status is "ok" (configs
    fetched), "partial" (configs fetched but a later page/part
    failed), "empty" (fetch succeeded, zero configs -- a dead
    or emptied source), "failed" (fetch error, zero configs)
    or "deadline" (not completed inside the fetch deadline;
    inconclusive, never counted as dead). Without this, dead
    sources were invisible: the funnel only ever listed
    sources that produced at least one config."""
    collect_fn = collect_fn or core.collect_links
    telegram_fn = telegram_fn or fetch_telegram_channel
    log_fn = log_fn or log
    sources = ordered_preset_sources()

    def fetch_one(entry):
        priority, label, url, _source_id_value = entry
        captured = []

        def capture(msg):
            captured.append(str(msg))
            log_fn(msg)

        if url is None:
            return list(core.PRESET_CONFIGS), captured
        remaining = (deadline - time.time()
                     if deadline is not None else None)
        if remaining is not None and remaining <= 0:
            return [], captured
        if url.startswith("https://t.me/s/"):
            channel = url.rsplit("/", 1)[1]
            limit = (TELEGRAM_MESSAGES_PER_CHANNEL
                     if channel in TELEGRAM_CHANNELS
                     else TELEGRAM_EXTRA_MESSAGES_PER_CHANNEL)
            kwargs = {"limit": limit, "log_fn": capture}
            if _accepts_kw(telegram_fn, "deadline"):
                kwargs["deadline"] = deadline
            try:
                return telegram_fn(channel, **kwargs), captured
            except Exception as exc:
                capture("Telegram channel %s: failed (%s), skipping"
                        % (channel, type(exc).__name__))
                return [], captured
        kwargs = {"log": capture}
        if _accepts_kw(collect_fn, "timeout"):
            kwargs["timeout"] = (
                FETCH_SOURCE_TIMEOUT if remaining is None
                else max(0.1, min(FETCH_SOURCE_TIMEOUT, remaining)))
        return collect_fn([url], **kwargs), captured

    fetched = [[] for _ in sources]
    captured_logs = [[] for _ in sources]
    completed = [False] * len(sources)
    failed = [False] * len(sources)

    def record_health():
        if health_out is None:
            return
        for i, (priority, label, _url, sid) in enumerate(sources):
            count = len(fetched[i] or [])
            if not completed[i]:
                status = "deadline"
            elif failed[i] or (count == 0 and _fetch_failure_logged(
                    captured_logs[i])):
                status = "failed"
            elif count == 0:
                status = "empty"
            elif _fetch_failure_logged(captured_logs[i]):
                status = "partial"
            else:
                status = "ok"
            health_out[sid] = {"label": label, "priority": priority,
                               "status": status, "count": count}

    if deadline is not None and time.time() >= deadline:
        log_fn("Fetch deadline hit; using 0/%d sources so far"
               % len(sources))
        record_health()
        return []
    pool = ThreadPoolExecutor(max_workers=FETCH_WORKERS)
    try:
        # Submit in priority order, not list order: the curated
        # 2026-12-26 expansion sources carry priority 2-3 but sit
        # at the END of ordered_preset_sources(), so FIFO queueing
        # fetched priority-5 aggregators first and could starve
        # the curated lists at the deadline. Output order below
        # still follows the source list.
        submit_order = sorted(
            range(len(sources)),
            key=lambda i: (sources[i][0], i))
        futures = {pool.submit(fetch_one, sources[i]): i
                   for i in submit_order}
        timeout = None
        if deadline is not None:
            timeout = max(0.0, deadline - time.time())
        try:
            for fut in as_completed(futures, timeout=timeout):
                idx = futures[fut]
                try:
                    links, captured = fut.result()
                    fetched[idx] = links or []
                    captured_logs[idx] = captured or []
                except Exception:
                    fetched[idx] = []
                    failed[idx] = True
                completed[idx] = True
        except Exception:
            log_fn("Fetch deadline hit; using %d/%d sources so far"
                   % (sum(completed), len(sources)))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    record_health()
    tagged = []
    for (priority, label, _url, source_id), links in zip(sources, fetched):
        for link in links or []:
            tagged.append((link, label, priority, source_id))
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
TELEGRAM_SOURCE_BONUS = 75  # Telegram channels first (میلاد request)
EXTRA_TELEGRAM_SOURCE_BONUS = 65  # extra Iranian channels, near-primary
OTHER_SOURCE_BONUSES = {
    "morpheus-lite": 20,
    "Van-sub": 15,
    "Van-direct": 15,
    "Alirewa-full": 10,
    # 2026-12-26 expansion (see EXTRA_FREE_SOURCES counts):
    # Iran-verified/tested curated lists below CNT-Cafe/Alirewa
    # top100 and Telegram, above generic aggregators (0).
    "CAA-iran-verified": 35,
    "morpheus-verified-iran": 30,
    "sakha1370-iran-top100": 30,
    "sakha1370-iran-verified": 30,
    "morpheus-verified": 25,
    "morpheus-top": 25,
    "lagzian-SS-Collector": 20,
    "Matin-super": 20,
    "PSG-mix": 15,
    "morpheus-iran": 15,
    "CAA-all": 10,
    "MhdiTaheri-mix": 10,
    "Matin-all": 10,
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
        if label[3:] in EXTRA_TELEGRAM_CHANNELS:
            return EXTRA_TELEGRAM_SOURCE_BONUS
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
    lowered_params = {str(k).lower(): v for k, v in params.items()}
    lowered = {str(k).lower(): v for k, v in vmess.items()}
    for key in keys:
        value = lowered_params.get(key)
        if value in (None, ""):
            value = lowered.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def config_transport(cfg):
    # VMess JSON: "net" is the transport and "type" is only the
    # header camouflage type (none/http). Reading "type" first
    # classified every real VMess link as transport "none", so
    # VMess TCP+TLS was never plain and VMess WS escaped WS caps.
    if cfg.protocol == "vmess":
        transport = _cfg_param(cfg, "net", "network").lower()
        if not transport:
            header = _cfg_param(cfg, "type").lower()
            transport = header if header not in ("none", "http") else "tcp"
    else:
        transport = _cfg_param(cfg, "type", "network", "net").lower()
    aliases = {"websocket": "ws", "splithttp": "xhttp",
               "http-upgrade": "httpupgrade", "raw": "tcp"}
    transport = aliases.get(transport, transport or "tcp")
    # TCP with an HTTP header camouflage (headerType=http, or
    # VMess net=tcp + type=http) is not plain TCP on the wire.
    if transport == "tcp":
        header = _cfg_param(cfg, "headertype").lower()
        if cfg.protocol == "vmess":
            header = header or _cfg_param(cfg, "type").lower()
        if header == "http":
            return "http"
    return transport


def _explicit_sni(cfg):
    """SNI spelled out in the link: sni=, Trojan peer=, or the
    VMess host field build_outbound uses as SNI."""
    sni = _cfg_param(cfg, "sni")
    if not sni and cfg.protocol == "trojan":
        sni = _cfg_param(cfg, "peer")
    if not sni and cfg.protocol == "vmess":
        sni = _cfg_param(cfg, "host")
    return sni


def _effective_sni(cfg):
    """SNI the core actually presents (mirrors build_outbound):
    explicit SNI, else -- for a domain server host -- the host
    domain itself (implicit SNI; sing-box does the same), else
    no SNI for a bare-IP host.

    Round-3 verification (alive_pool 196 plain_ip + 4
    plain_domain, plain tunnel-ok 472): no code path rewrites a
    domain host to its resolved IP (geo/TCP resolution never
    mutates cfg.host), so domain configs were not becoming
    plain_ip after resolve. They were being lost earlier: a
    domain TCP+TLS config with no explicit sni= was classified
    tls_other/tier-2 even though it presents SNI=<its domain>
    on the wire, and dedup preferred the IP copy of a server
    (plain bonus) over that domain copy. Explicit-SNI domain
    remains the proven shape; implicit-SNI domain is plain too
    but ranks a quarter-tier below it (pattern_rank), since
    some clients may not default SNI the same way."""
    sni = _explicit_sni(cfg)
    if sni:
        return sni
    host = _domain_of(cfg.host)
    return host if host and not _is_ip(host) else ""


def sni_is_implicit(cfg):
    """Plain-domain shape relying on implicit (host-default) SNI
    rather than an explicit matching sni= in the link."""
    return bool(not _explicit_sni(cfg)
                and _domain_of(cfg.host)
                and not _is_ip(_domain_of(cfg.host)))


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
    presented = [_domain_of(_effective_sni(cfg)),
                 _domain_of(_cfg_param(cfg, "host"))]
    presented = [d for d in presented if d]
    if _is_cloudflare_host(host):
        return True
    if any(_is_cloudflare_host(d) for d in presented):
        return True
    return any(not _same_domain_family(host, d) for d in presented)


def config_alpn(cfg):
    raw = urllib.parse.unquote(_cfg_param(cfg, "alpn"))
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def _sni_matches_host(cfg):
    host = _domain_of(cfg.host)
    sni = _domain_of(_effective_sni(cfg))
    return bool(host and sni and not _is_ip(host)
                and not _is_ip(sni)
                and (sni == host or sni.endswith("." + host)
                     or host.endswith("." + sni)))


def _plain_tls_security_ok(cfg):
    security = config_security(cfg)
    if cfg.protocol == "trojan":
        return security in ("", "tls")  # Trojan is TLS by design
    return cfg.protocol in ("vless", "vmess") and security == "tls"


def is_domain_tcp_tls(cfg):
    """Known-good shape #1: VLESS/Trojan plain TCP+TLS to a domain
    whose SNI matches that domain, on ANY port (443 and 9443 both
    worked for the user; fp=chrome on the latter)."""
    return bool(_plain_tls_security_ok(cfg)
                and config_transport(cfg) == "tcp"
                and _sni_matches_host(cfg))


def is_ip_no_sni_tcp_tls(cfg):
    """Known-good shape #2: plain TCP+TLS to a bare IP with no SNI,
    on any port (incl. high ports)."""
    return bool(_plain_tls_security_ok(cfg)
                and config_transport(cfg) == "tcp"
                and _is_ip(_domain_of(cfg.host))
                and not _domain_of(_effective_sni(cfg)))


def is_plain_tcp_tls(cfg):
    """ONLY the two shapes that have actually worked on the user's
    ISP: domain TCP+TLS presenting its own domain as SNI
    (explicit sni=, or implicit host-default SNI -- see
    _effective_sni; implicit ranks below explicit), and bare-IP
    TCP+TLS presenting no SNI. A mismatched/borrowed SNI is NOT
    plain: the 2026-12-26 list was mostly those lookalikes and
    only 1/10 worked, even though Iran eyeball probes passed."""
    return is_domain_tcp_tls(cfg) or is_ip_no_sni_tcp_tls(cfg)


def config_pattern_class(cfg):
    """Coarse protocol/transport class for pool quotas/diversity
    and aggregate bot feedback (never contains host/credentials)."""
    transport = config_transport(cfg)
    security = config_security(cfg)
    if is_domain_tcp_tls(cfg):
        return "plain_domain_sni"
    if is_ip_no_sni_tcp_tls(cfg):
        return "plain_ip_no_sni"
    if security == "reality":
        return "reality_tcp" if transport == "tcp" else "reality_other"
    if transport in ("ws", "httpupgrade", "xhttp", "grpc"):
        return "tls_transport"
    if cfg.protocol == "ss":
        return "ss"
    if security == "tls" or cfg.protocol in ("trojan", "vmess"):
        return "tls_other"
    return "other"


def pattern_tier(cfg):
    """0 domain/SNI-match plain, 1 IP/no-SNI plain, 2 SS/TLS-over-TCP
    lookalikes, 3 WS/gRPC+TLS with matching SNI, 4 Reality/other.
    Plain is scarce (3 working in 2026-12-26 scan) so tiers 2-3 fill
    the list below plain instead of returning 3 configs; Reality last.
    Observed feedback: WS lists repeatedly failed on the user ISP,
    so WS sits below SS/TCP-TLS despite strong Iran probe evidence."""
    if is_domain_tcp_tls(cfg):
        return 0
    if is_ip_no_sni_tcp_tls(cfg):
        return 1
    transport = config_transport(cfg)
    security = config_security(cfg)
    if security == "reality":
        return 4
    if transport in ("ws", "httpupgrade", "xhttp", "grpc"):
        return 3 if (security == "tls" or cfg.protocol == "trojan") and _sni_matches_host(cfg) else 4
    if cfg.protocol == "ss" or security == "tls" or cfg.protocol == "trojan":
        return 2
    return 4


def pattern_rank(cfg):
    """Ordering rank: pattern_tier, except VMess in a plain shape
    ranks half a tier below VLESS/Trojan plain. Field evidence
    (2026-12-26/27): configs that worked on the user's ISP were
    plain VLESS/Trojan TCP+TLS; VMess-over-TLS is a lookalike with
    no confirmed working sample, yet after the IP/no-SNI tunnel
    fix it flooded the plain pool (461 of 480 alive plain in the
    2026-12-27 scan), crowding the proven shapes out of the
    top-10. VMess plain still fills below VLESS/Trojan plain and
    above tier-2 SS/lookalikes. Implicit-SNI domain plain (no
    sni= in the link; SNI defaults to the host domain) ranks a
    quarter-tier below explicit-SNI domain plain, the proven
    shape, but still above IP plain. Caps/quotas keep using
    the integer pattern_tier."""
    tier = pattern_tier(cfg)
    rank = float(tier)
    if tier == 0 and sni_is_implicit(cfg):
        rank += 0.25
    if tier < 2 and cfg.protocol == "vmess":
        rank += 0.5
    return rank


def fingerprint_bonus(cfg):
    fp = _cfg_param(cfg, "fp", "fingerprint").lower()
    if fp == "chrome":
        return 20
    return 5 if fp else 0


def iran_reachability_score(cfg):
    """Transport score: higher = likelier to pass Iran ISP DPI.

    Field results 2026-12-26: every working config was plain VLESS
    TCP + ordinary TLS -- domain with matching SNI (443, ALPN h2;
    and 9443 with fp=chrome) or bare IP with no SNI on a high port.
    Reality/WS/gRPC and plain-TLS lookalikes (mismatched SNI) mostly
    failed even when Iran probes passed them, so they score far
    below and are capped to fill-only in the shown list."""
    transport = config_transport(cfg)
    security = config_security(cfg)
    host = _domain_of(cfg.host)
    sni = _domain_of(_effective_sni(cfg))
    if is_domain_tcp_tls(cfg):
        score = 160
    elif is_ip_no_sni_tcp_tls(cfg):
        score = 140
    elif transport in ("ws", "httpupgrade", "xhttp", "grpc") \
            and (security == "tls" or cfg.protocol == "trojan"):
        score = 35 if _sni_matches_host(cfg) else 15
    elif security == "tls" or cfg.protocol == "trojan":
        score = 45  # TLS-over-TCP lookalike: mismatched/absent SNI
    elif security == "reality":
        score = -40
    elif cfg.protocol == "ss":
        score = 50 if cfg.port == 443 else 20
    elif cfg.protocol == "hysteria2":
        score = 5
    else:
        score = -30
    if pattern_tier(cfg) < 2:
        if cfg.protocol == "vmess":
            # Plain shape but unproven protocol (see pattern_rank):
            # below VLESS/Trojan plain, above tier-2 lookalikes.
            score -= 40
        if pattern_tier(cfg) == 0 and sni_is_implicit(cfg):
            # Implicit-SNI domain plain: same wire SNI in the
            # tester, but explicit sni= is the proven shape.
            score -= 15
        score += fingerprint_bonus(cfg)
        alpn = config_alpn(cfg)
        if {"h2", "http/1.1"}.issubset(alpn):
            score += 20
        elif "h2" in alpn:
            score += 15
        elif alpn:
            score += 5
        if cfg.port == 443:
            score += 5  # any port is fine; 443 only a small bonus
        if _cfg_param(cfg, "flow"):
            score -= 10
        return score
    if cfg.port == 443:
        score += 5
    if is_cloudflare_fronted(cfg):
        score -= 20
    if security == "reality":
        if _is_ip(host):
            score -= 30
        if sni and not _sni_matches_host(cfg):
            score -= 25
        if _cfg_param(cfg, "flow"):
            score -= 10
    elif security == "tls" and sni and not _sni_matches_host(cfg):
        score -= 15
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
            + float(getattr(res, "source_success_bonus", 0) or 0)
            - min(latency, 1000) / 25.0)


def prepare_prioritized(tagged, max_per_host_port=0, log_fn=None):
    """Parse + dedup-first, keeping source priority on each config.

    Configs are ordered by (source priority, Iran-reachability)
    BEFORE dedup, so the per-host cap and duplicate slots keep the
    curated/Iran-friendly copy instead of a big-list copy."""
    log_fn = log_fn or log
    parsed = []
    unparsed = 0
    per_source_count = {}
    for idx, entry in enumerate(tagged):
        link, label, priority = entry[:3]
        source_id = entry[3] if len(entry) > 3 else label
        # Position within its own source. Telegram links arrive
        # newest-message-first, so position drives freshness_score.
        position = per_source_count.get(source_id, 0)
        per_source_count[source_id] = position + 1
        cfg = core.parse_config(link)
        if cfg is None:
            unparsed += 1
            continue
        cfg.source_label = label
        cfg.source_id = source_id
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


def source_id(res):
    return (getattr(res.config, "source_id", "")
            or source_label(res) or "unknown")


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
                  iran_reserve=IRAN_STAGE1_RESERVE,
                  per_source_min=SOURCE_STAGE1_MIN):
    """Pick tunnel-test survivors with per-source reserved slots.

    Every distinct source with TCP-alive configs first receives a
    reserved quota (scaled down when the cap is small, but at
    least one slot per source whenever the cap allows), so a huge
    aggregator cannot crowd out a small subscription/channel.
    Remaining slots preserve Iran-source priority, then overall
    stage-1 order.
    """
    if cap <= 0:
        return []
    ordered = sorted(alive, key=stage1_order_key)
    groups = {}
    for res in ordered:
        groups.setdefault(source_id(res), []).append(res)
    selected, chosen = [], set()

    def take(res):
        if len(selected) < cap and id(res) not in chosen:
            selected.append(res)
            chosen.add(id(res))

    # Plain TCP/TLS shapes are scarce among working configs and are
    # the only shapes proven on the user's ISP: tunnel-test every
    # plain candidate first (up to 60% of cap) regardless of source.
    plain_cap = max(1, int(cap * 0.6))
    for res in ordered:
        if len(selected) >= plain_cap:
            break
        if pattern_tier(res.config) < 2:
            take(res)
    if groups:
        # Reserve at most half the cap for quotas; with 126
        # sources and cap=12000 the quota is per_source_min (40).
        quota = min(per_source_min,
                    max(1, cap // max(1, len(groups) * 2)))
        # Round-robin by quota depth. Groups are visited in the
        # order their best config appears in stage-1 order, which
        # keeps Iran/curated sources first within each round.
        for depth in range(quota):
            for group in groups.values():
                if depth < len(group):
                    take(group[depth])
                if len(selected) >= cap:
                    break
            if len(selected) >= cap:
                break
    # Fill with Iran sources up to the reserve, then best others,
    # then any remaining Iran overflow / overall order.
    iran = [r for r in ordered if is_iran_source(r)]
    others = [r for r in ordered if not is_iran_source(r)]
    reserve = max(0, min(iran_reserve, cap))
    for res in iran:
        if sum(1 for r in selected if is_iran_source(r)) >= reserve:
            break
        take(res)
    # Per-pattern cap so one shape (e.g. SS/Reality) cannot eat
    # the whole tunnel budget; backfill below if slots remain.
    pattern_cap = max(50, int(cap * 0.25))
    pattern_counts = {}
    for res in selected:
        pattern_counts[pattern_bucket(res)] = \
            pattern_counts.get(pattern_bucket(res), 0) + 1
    for res in others:
        bucket = pattern_bucket(res)
        if pattern_counts.get(bucket, 0) >= pattern_cap:
            continue
        before = len(selected)
        take(res)
        if len(selected) > before:
            pattern_counts[bucket] = pattern_counts.get(bucket, 0) + 1
    for res in ordered:
        take(res)
    chosen_list = [r for r in ordered if id(r) in chosen]
    return sorted(chosen_list,
                  key=lambda r: (pattern_rank(r.config),
                                 stage1_order_key(r)))


def finalist_order_key(res):
    """Pre-Iran-probe finalist order: Iran-friendly source/transport
    and freshness first, then tunnel latency. Exit country, hosting
    flags and Muse fields intentionally play no part."""
    latency = res.latency_ms if res.latency_ms >= 0 else 1e9
    return (pattern_rank(res.config), -candidate_score(res), latency,
            min(source_priority(res), 5))


# Backward-compatible names for older imports/tests.
def stage3_order_key(res):
    return finalist_order_key(res)

def order_finalists(candidates):
    return sorted(candidates, key=finalist_order_key)


def order_stage3(candidates):
    return order_finalists(candidates)


def _round_robin_by_source(ordered, cap, max_per_source=None):
    groups = {}
    for res in ordered:
        groups.setdefault(source_id(res), []).append(res)
    selected, chosen = [], set()
    depth = 0
    while len(selected) < cap:
        progressed = False
        for group in groups.values():
            if max_per_source is not None and depth >= max_per_source:
                continue
            if depth < len(group):
                res = group[depth]
                if id(res) not in chosen:
                    selected.append(res)
                    chosen.add(id(res))
                    progressed = True
                    if len(selected) >= cap:
                        break
        if not progressed:
            break
        depth += 1
    return selected


def select_finalists(candidates, cap=FINALIST_CAP):
    """Finalist/qualification pool: plain TCP/TLS first, expanded
    across ALL sources, deduped by server host:port.

    Domain/SNI-match plain reserves up to 50% of the pool, all plain
    (incl. IP/no-SNI) up to 85%, round-robin by source within each
    class so every one of the 126 sources that has plain working
    configs is represented before non-plain fill. Unused reservations
    fill by overall order, so no slot is wasted when plain is scarce.
    Returned in finalist order (plain tiers first), so speed/probe
    batches spend budget on plain shapes first."""
    if cap <= 0:
        return []
    ordered = []
    seen_host_port = set()
    for res in order_finalists(candidates):
        key = (core.norm_host(res.config.host), res.config.port)
        if key in seen_host_port:
            continue
        seen_host_port.add(key)
        ordered.append(res)
    selected, chosen = [], set()

    def take_many(items, limit):
        for res in items:
            if len(selected) >= min(cap, limit):
                break
            if id(res) not in chosen:
                selected.append(res)
                chosen.add(id(res))

    # Rolling-pool members are retested first: they qualified in a
    # previous run and only need tunnel+evidence confirmation.
    take_many([r for r in ordered if getattr(r, "pool_member", False)],
              min(cap, POOL_MAX))
    classes = {}
    for res in ordered:
        classes.setdefault(config_pattern_class(res.config),
                           []).append(res)
    take_many(_round_robin_by_source(
        classes.get("plain_domain_sni", []), cap),
        max(1, int(cap * 0.50 + 0.999)))
    plain = [r for r in ordered if pattern_tier(r.config) < 2]
    take_many(_round_robin_by_source(plain, cap),
              max(len(selected), int(cap * 0.85 + 0.999)))
    # Small non-plain reserve (fill candidates), source-spread.
    alternatives = [r for r in ordered if pattern_tier(r.config) >= 2]
    take_many(_round_robin_by_source(alternatives, cap), cap)
    take_many(ordered, cap)
    return [r for r in ordered if id(r) in chosen]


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
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise IranRateLimited("check-host rate-limited (429)")
        raise
    # check-host reports its strict creation limit as HTTP 200
    # {"error": "limit_exceeded"} rather than 429. Treat it exactly
    # like a 429: stop creating checks for this run.
    if isinstance(data, dict) and str(
            data.get("error") or "").lower() in (
            "limit_exceeded", "rate_limit", "too_many_requests"):
        raise IranRateLimited("check-host limit_exceeded")
    return data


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


def select_iran_check_candidates(clean, risky=None, limit=IRAN_CHECK_MAX):
    """TCP candidates for polite Iran probing.

    Quality-ordered, deduped by host:port, UDP skipped (TCP-only
    probes), and round-robined by source with a small per-source
    cap before filling by quality. This spreads the limited Iran
    probe budget across sources instead of spending it on one list.
    """
    usable = order_finalists(list(clean) + list(risky or []))
    tcp = []
    seen = set()
    for res in usable:
        if res.config.protocol in UDP_PROTOCOLS:
            continue
        key = (core.norm_host(res.config.host), res.config.port)
        if key in seen:
            continue
        seen.add(key)
        tcp.append(res)
    per_source_cap = max(2, (limit + 9) // 10) if limit else 0
    selected = _round_robin_by_source(
        tcp, limit, max_per_source=per_source_cap)
    chosen = {id(r) for r in selected}
    for res in tcp:
        if len(selected) >= limit:
            break
        if id(res) not in chosen:
            selected.append(res)
            chosen.add(id(res))
    return selected

def annotate_iran_reachability(clean, risky=None, opener=None,
                               log_fn=None, clock=None, sleep_fn=None,
                               nodes=None,
                               deadline_seconds=IRAN_CHECK_DEADLINE_SECONDS,
                               max_checks=IRAN_CHECK_MAX,
                               workers=IRAN_CHECK_WORKERS,
                               create_delay=IRAN_CHECK_CREATE_DELAY,
                               poll_timeout=IRAN_CHECK_POLL_TIMEOUT,
                               poll_interval=IRAN_CHECK_POLL_INTERVAL,
                               candidates=None, reset=True):
    """Run the Iran stage and stamp iran_ok/iran_tested on every
    usable result sharing the tested host:port. Failures stay
    unknown. `candidates` lets the batched qualifier choose the
    exact next batch; `reset=False` preserves earlier batches."""
    log_fn = log_fn or log
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    usable = list(clean) + list(risky or [])
    if reset:
        for res in usable:
            res.iran_ok = 0
            res.iran_tested = 0
    stats = {"checked": 0, "reachable": 0, "unreachable": 0,
             "unknown": 0, "nodes": 0, "rate_limited": False}
    if candidates is None:
        candidates = select_iran_check_candidates(clean, risky,
                                                  limit=max_checks)
    else:
        candidates = list(candidates)[:max_checks]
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
            outcomes[(core.norm_host(res.config.host), res.config.port)] = outcome
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for res in usable:
        outcome = outcomes.get((core.norm_host(res.config.host),
                                res.config.port))
        if outcome:
            res.iran_ok = outcome["ok"]
            res.iran_tested = outcome["tested"]
    for res in candidates:
        outcome = outcomes.get((core.norm_host(res.config.host),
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
# Iran eyeball/home-network reachability via Globalping probes
# ---------------------------------------------------------------------------
# check-host's Iranian nodes sit in datacenters; Globalping probes
# with the eyeball-network tag sit on home/office ISP connections,
# much closer to Van's own internet (filtering often applies to
# consumer connections only). No auth needed (250 tests/hour/IP
# unauthenticated; one test = one probe). Budget: top 15 candidates
# x 3 probes = 45 tests/run, 2 runs/hour = 90/hour, well under 250.
#   POST /v1/measurements {"type":"ping","target":host,
#     "locations":[{"magic":"Iran+eyeball-network","limit":3}],
#     "limit":3,"measurementOptions":{"protocol":"TCP",
#     "port":port,"packets":2}}        -> {"id":..., "probesCount":3}
#   GET  /v1/measurements/<id>  poll until status != "in-progress";
#     results[].result = {"status":"finished","stats":{"rcv":..,
#     "loss":..},"timings":[{"rtt":..}]} or a failed status.
# 429 / no probes / timeout / any error = unknown (no mark, no
# demotion), except a 429 stops the whole stage politely.

class GlobalpingRateLimited(Exception):
    """Globalping answered 429: stop the whole eyeball stage."""


def _globalping_request(method, path, body, opener, timeout):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json",
               "Accept": "application/json",
               "User-Agent": "muse-config-scan/1.0"}
    token = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(
        "https://api.globalping.io" + path, data=data, method=method,
        headers=headers)
    try:
        with opener(req, timeout=max(1, timeout)) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise GlobalpingRateLimited("Globalping rate-limited (429)")
        raise


def _globalping_probe_state(entry):
    """One results[] entry -> True/False/None (pending/unknown)."""
    if not isinstance(entry, dict):
        return None
    result = entry.get("result")
    if not isinstance(result, dict):
        return None
    status = str(result.get("status") or "").lower()
    if status in ("in-progress", "in_progress", "pending", ""):
        # A finished-looking stats block still counts.
        if not isinstance(result.get("stats"), dict):
            return None
    stats = result.get("stats") if isinstance(
        result.get("stats"), dict) else {}
    timings = result.get("timings")
    if isinstance(timings, list) and any(
            isinstance(t, dict) and t.get("rtt") is not None
            for t in timings):
        return True
    rcv = stats.get("rcv")
    if isinstance(rcv, (int, float)):
        return rcv > 0
    loss = stats.get("loss")
    if isinstance(loss, (int, float)) and stats.get("total"):
        return loss < 100
    if status == "finished":
        return False  # finished with no replies = unreachable
    return None


def parse_globalping_result(data):
    """{"ok","tested"} from a measurement response, or None while
    still in progress / no probe gave a definite answer."""
    if not isinstance(data, dict):
        return None
    results = data.get("results")
    if not isinstance(results, list) or not results:
        return None
    states = [_globalping_probe_state(e) for e in results]
    status = str(data.get("status") or "").lower()
    if status in ("in-progress", "in_progress") \
            and any(s is None for s in states):
        return None
    tested = sum(1 for s in states if s is not None)
    if not tested:
        return None
    return {"ok": sum(1 for s in states if s is True),
            "tested": tested}


def _globalping_body(host, port, probes, eyeball=True):
    location = {"country": "IR", "limit": probes}
    if eyeball:
        location["tags"] = ["eyeball-network"]
    # Do NOT also send a global "limit": the API treats per-location
    # and global limits as mutually exclusive and rejects both (400).
    return {"type": "ping", "target": host,
            "locations": [location],
            "timeout": 10,
            "inProgressUpdates": True,
            "measurementOptions": {"protocol": "TCP", "port": port,
                                   "packets": 2}}


def globalping_tcp(host, port, opener=None, deadline=None,
                   clock=None, sleep_fn=None,
                   probes=GLOBALPING_PROBES,
                   poll_timeout=GLOBALPING_POLL_TIMEOUT,
                   poll_interval=GLOBALPING_POLL_INTERVAL,
                   limiter=None):
    """TCP-test host:port from Iranian probes, eyeball first.

    Returns {"ok","tested","network"} on a definite answer, or
    {"ok":0,"tested":0,"error":...} when unknown so callers can
    log *why* (the old code swallowed every error as unknown,
    hiding a request-shape bug). Raises GlobalpingRateLimited
    on 429. If no eyeball probe is available (422), retries once
    with any Iranian probe and labels it network="iran_any" —
    still genuine Iran evidence, just not necessarily residential.
    """
    opener = opener or urllib.request.urlopen
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    poll_deadline = clock() + poll_timeout
    if deadline is not None:
        poll_deadline = min(poll_deadline, deadline)
    created = None
    network = "eyeball"
    for eyeball in (True, False):
        if limiter is not None and not limiter.wait(poll_deadline):
            return {"ok": 0, "tested": 0, "error": "deadline"}
        try:
            created = _globalping_request(
                "POST", "/v1/measurements",
                _globalping_body(host, port, probes, eyeball), opener,
                min(15, max(1, poll_deadline - clock())))
        except GlobalpingRateLimited:
            raise
        except urllib.error.HTTPError as exc:
            if eyeball and exc.code == 422:
                network = "iran_any"
                continue
            return {"ok": 0, "tested": 0,
                    "error": "http_%d" % exc.code}
        except Exception as exc:
            return {"ok": 0, "tested": 0,
                    "error": type(exc).__name__}
        if isinstance(created, dict) and created.get("id") \
                and created.get("probesCount") != 0:
            break
        if eyeball:
            network = "iran_any"
            created = None
            continue
        return {"ok": 0, "tested": 0, "error": "no_probes"}
    if not isinstance(created, dict) or not created.get("id"):
        return {"ok": 0, "tested": 0, "error": "no_probes"}
    measurement_id = str(created["id"])
    while True:
        remaining = poll_deadline - clock()
        if remaining <= 0:
            return {"ok": 0, "tested": 0, "error": "timeout"}
        sleep_fn(min(poll_interval, remaining))
        if clock() > poll_deadline:
            return {"ok": 0, "tested": 0, "error": "timeout"}
        try:
            data = _globalping_request(
                "GET", "/v1/measurements/"
                + urllib.parse.quote(measurement_id), None, opener,
                min(15, max(1, poll_deadline - clock())))
        except GlobalpingRateLimited:
            raise
        except urllib.error.HTTPError as exc:
            return {"ok": 0, "tested": 0,
                    "error": "poll_http_%d" % exc.code}
        except Exception as exc:
            return {"ok": 0, "tested": 0,
                    "error": type(exc).__name__}
        outcome = parse_globalping_result(data)
        if outcome is not None:
            outcome["network"] = network
            return outcome
        if isinstance(data, dict) and str(
                data.get("status") or "").lower() not in (
                "in-progress", "in_progress", ""):
            return {"ok": 0, "tested": 0, "error": "indefinite"}

def _globalping_tls_body(host, port, sni, probes, eyeball=True):
    location = {"country": "IR", "limit": probes}
    if eyeball:
        location["tags"] = ["eyeball-network"]
    request = {"method": "HEAD", "path": "/"}
    if sni and not _is_ip(sni):
        request["host"] = sni
    # Only host/port/SNI leave the runner: never config path,
    # UUID, password or other credentials.
    return {"type": "http", "target": host,
            "locations": [location], "timeout": 10,
            "inProgressUpdates": True,
            "measurementOptions": {"protocol": "HTTPS",
                                   "port": port,
                                   "request": request}}


def _globalping_tls_probe_state(entry):
    if not isinstance(entry, dict):
        return None
    result = entry.get("result")
    if not isinstance(result, dict):
        return None
    status = str(result.get("status") or "").lower()
    if status in ("in-progress", "in_progress", "pending", ""):
        return None
    timings = result.get("timings")
    if isinstance(timings, dict) and timings.get("tls") is not None:
        return True
    if result.get("tls"):
        return True
    if isinstance(result.get("statusCode"), int):
        return True
    if status == "finished":
        return False
    return None


def parse_globalping_tls_result(data):
    if not isinstance(data, dict):
        return None
    results = data.get("results")
    if not isinstance(results, list) or not results:
        return None
    states = [_globalping_tls_probe_state(e) for e in results]
    status = str(data.get("status") or "").lower()
    if status in ("in-progress", "in_progress") and any(
            x is None for x in states):
        return None
    tested = sum(1 for x in states if x is not None)
    if not tested:
        return None
    return {"ok": sum(1 for x in states if x is True),
            "tested": tested}


def tls_applicable(cfg):
    return (cfg.protocol not in UDP_PROTOCOLS
            and (config_security(cfg) in ("tls", "reality")
                 or cfg.protocol == "trojan"))


def config_sni(cfg):
    # SNI the core presents; a WS Host header is not the TLS SNI
    # for non-VMess configs, so do not probe with it.
    return (_domain_of(_effective_sni(cfg))
            or _domain_of(cfg.host))


def globalping_tls(host, port, sni, opener=None, deadline=None,
                   clock=None, sleep_fn=None,
                   probes=GLOBALPING_TLS_PROBES,
                   poll_timeout=GLOBALPING_POLL_TIMEOUT,
                   poll_interval=GLOBALPING_POLL_INTERVAL,
                   limiter=None):
    """HTTPS/TLS handshake from Iranian eyeball probes."""
    opener = opener or urllib.request.urlopen
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    poll_deadline = clock() + poll_timeout
    if deadline is not None:
        poll_deadline = min(poll_deadline, deadline)
    created = None
    for eyeball in (True, False):
        if limiter is not None and not limiter.wait(poll_deadline):
            return {"ok": 0, "tested": 0, "error": "deadline"}
        try:
            created = _globalping_request(
                "POST", "/v1/measurements",
                _globalping_tls_body(host, port, sni, probes, eyeball),
                opener, min(15, max(1, poll_deadline - clock())))
        except GlobalpingRateLimited:
            raise
        except urllib.error.HTTPError as exc:
            if eyeball and exc.code == 422:
                continue
            return {"ok": 0, "tested": 0, "error": "http_%d" % exc.code}
        except Exception as exc:
            return {"ok": 0, "tested": 0, "error": type(exc).__name__}
        if isinstance(created, dict) and created.get("id") and created.get("probesCount") != 0:
            break
        created = None
        if not eyeball:
            return {"ok": 0, "tested": 0, "error": "no_probes"}
    if not isinstance(created, dict) or not created.get("id"):
        return {"ok": 0, "tested": 0, "error": "no_probes"}
    mid = str(created["id"])
    while True:
        remaining = poll_deadline - clock()
        if remaining <= 0:
            return {"ok": 0, "tested": 0, "error": "timeout"}
        sleep_fn(min(poll_interval, remaining))
        try:
            data = _globalping_request(
                "GET", "/v1/measurements/" + urllib.parse.quote(mid),
                None, opener, min(15, max(1, poll_deadline - clock())))
        except GlobalpingRateLimited:
            raise
        except urllib.error.HTTPError as exc:
            return {"ok": 0, "tested": 0,
                    "error": "poll_http_%d" % exc.code}
        except Exception as exc:
            return {"ok": 0, "tested": 0, "error": type(exc).__name__}
        outcome = parse_globalping_tls_result(data)
        if outcome is not None:
            return outcome
        if isinstance(data, dict) and str(data.get("status") or "").lower() not in ("in-progress", "in_progress", ""):
            return {"ok": 0, "tested": 0, "error": "indefinite"}


def annotate_globalping_tls(usable, candidates, opener=None,
                            log_fn=None, clock=None, sleep_fn=None,
                            deadline_seconds=GLOBALPING_DEADLINE_SECONDS):
    log_fn = log_fn or log
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    stats = {"checked": 0, "reachable": 0, "unreachable": 0,
             "unknown": 0, "rate_limited": False, "errors": {}}
    candidates = [r for r in candidates if tls_applicable(r.config)]
    if not candidates:
        return stats
    deadline = clock() + deadline_seconds
    limiter = _CreateLimiter(GLOBALPING_CREATE_DELAY, clock, sleep_fn)
    outcomes = {}
    # Serial-ish (2 workers): small Iran probe pool, polite creation.
    def run_one(res):
        return res, globalping_tls(
            res.config.host, res.config.port, config_sni(res.config),
            opener=opener, deadline=deadline, clock=clock,
            sleep_fn=sleep_fn, limiter=limiter)
    pool = ThreadPoolExecutor(max_workers=2)
    try:
        futures = {pool.submit(run_one, r): r for r in candidates}
        for fut in as_completed(futures):
            try:
                res, outcome = fut.result()
            except GlobalpingRateLimited:
                stats["rate_limited"] = True
                continue
            except Exception:
                continue
            outcomes[host_port_key(res)] = outcome
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for res in usable:
        outcome = outcomes.get(host_port_key(res))
        if outcome and outcome.get("tested"):
            res.tls_ok = outcome["ok"]
            res.tls_tested = outcome["tested"]
    for res in candidates:
        outcome = outcomes.get(host_port_key(res))
        if outcome and outcome.get("tested"):
            stats["checked"] += 1
            stats["reachable" if outcome["ok"] else "unreachable"] += 1
        else:
            stats["unknown"] += 1
            err = (outcome or {}).get("error", "no_outcome")
            stats["errors"][err] = stats["errors"].get(err, 0) + 1
    log_fn("Globalping Iran TLS: %d tested, %d handshake-ok, "
           "%d failed, %d unknown errors=%s%s"
           % (stats["checked"], stats["reachable"],
              stats["unreachable"], stats["unknown"], stats["errors"],
              " (429)" if stats["rate_limited"] else ""))
    return stats


class CheckHostOneRateLimited(Exception):
    """check-host.one answered 429: stop this provider for the run."""


def _checkhost_one_request(method, path, body, opener, timeout):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        "https://check-host.one" + path, data=data, method=method,
        headers={"Content-Type": "application/json",
                 "Accept": "application/json",
                 "User-Agent": "iran-config-scanner/1.0"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise CheckHostOneRateLimited("check-host.one 429")
        raise


def parse_checkhost_one_result(data):
    """{ok, tested, eyeball_ok, eyeball_tested} from a finished
    check-host.one TCP-ping measurement. A probe counts ok when it
    received at least one TCP reply; only IR probes count."""
    ok = tested = eye_ok = eye_tested = 0
    for entry in (data or {}).get("results") or []:
        probe = entry.get("probe") or {}
        if str(probe.get("country", "")).upper() != "IR":
            continue
        result = entry.get("result") or {}
        stats = result.get("stats") or {}
        if result.get("status") not in (None, "finished") \
                and not stats:
            continue
        tested += 1
        received = int(stats.get("rcv") or 0)
        if received > 0:
            ok += 1
        if "eyeball-network" in (probe.get("tags") or []):
            eye_tested += 1
            if received > 0:
                eye_ok += 1
    return {"ok": ok, "tested": tested,
            "eyeball_ok": eye_ok, "eyeball_tested": eye_tested}


def checkhost_one_tcp(host, port, opener=None, deadline=None,
                      clock=None, sleep_fn=None,
                      probes=CHECKHOST_ONE_PROBES,
                      poll_timeout=CHECKHOST_ONE_POLL_TIMEOUT,
                      poll_interval=CHECKHOST_ONE_POLL_INTERVAL):
    """TCP-ping host:port from Iranian check-host.one servers."""
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    end = clock() + poll_timeout
    if deadline is not None:
        end = min(end, deadline)
    if clock() >= end:
        return {"ok": 0, "tested": 0, "error": "deadline"}
    created = _checkhost_one_request(
        "POST", "/api/v1/measurements",
        {"type": "ping", "target": host, "limit": probes,
         "locations": [{"country": "IR"}],
         "measurementOptions": {"protocol": "TCP", "port": int(port),
                                "packets": 2}},
        opener, timeout=min(15, max(0.1, end - clock())))
    mid = created.get("id") if isinstance(created, dict) else None
    if not mid:
        return {"ok": 0, "tested": 0, "error": "no_id"}
    while True:
        if clock() >= end:
            return {"ok": 0, "tested": 0, "error": "poll_timeout"}
        data = _checkhost_one_request(
            "GET", "/api/v1/measurements/" + str(mid), None,
            opener, timeout=min(15, max(0.1, end - clock())))
        if not isinstance(data, dict) \
                or data.get("status") != "in-progress":
            return parse_checkhost_one_result(
                data if isinstance(data, dict) else {})
        if clock() >= end:
            return {"ok": 0, "tested": 0, "error": "poll_timeout"}
        sleep_fn(min(poll_interval, max(0.0, end - clock())))


def annotate_checkhost_one_reachability(
        usable, candidates, opener=None, log_fn=None, clock=None,
        sleep_fn=None, deadline_seconds=CHECKHOST_ONE_DEADLINE_SECONDS,
        max_checks=CHECKHOST_ONE_MAX):
    """Serial, paced third-provider stage; stamps cho_ok/cho_tested
    (and eyeball split) on results sharing the tested host:port."""
    log_fn = log_fn or log
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    stats = {"checked": 0, "reachable": 0, "unreachable": 0,
             "unknown": 0, "rate_limited": False, "errors": {}}
    deadline = clock() + deadline_seconds
    outcomes = {}
    _candidates = list(candidates)[:max_checks]
    for _idx, res in enumerate(_candidates):
        if clock() > deadline:
            stats["unknown"] += 1
            stats["errors"]["deadline"] = \
                stats["errors"].get("deadline", 0) + 1
            continue
        try:
            outcome = checkhost_one_tcp(
                res.config.host, res.config.port, opener=opener,
                deadline=deadline, clock=clock, sleep_fn=sleep_fn)
        except CheckHostOneRateLimited:
            stats["rate_limited"] = True
            stats["unknown"] += 1
            break
        except Exception as exc:
            outcome = {"ok": 0, "tested": 0,
                       "error": type(exc).__name__}
        outcomes[(core.norm_host(res.config.host), res.config.port)] = outcome
        if _idx + 1 < len(_candidates):
            # Pace creations without sleeping past the deadline;
            # the next iteration then counts as deadline-unknown.
            sleep_fn(min(CHECKHOST_ONE_CREATE_DELAY,
                         max(0.0, deadline - clock())))
    for res in usable:
        outcome = outcomes.get((core.norm_host(res.config.host),
                                res.config.port))
        if outcome and outcome.get("tested"):
            res.cho_ok = outcome["ok"]
            res.cho_tested = outcome["tested"]
            res.cho_eyeball_ok = outcome.get("eyeball_ok", 0)
            res.cho_eyeball_tested = outcome.get("eyeball_tested", 0)
    for outcome in outcomes.values():
        if outcome.get("tested"):
            stats["checked"] += 1
            if outcome["ok"]:
                stats["reachable"] += 1
            else:
                stats["unreachable"] += 1
        else:
            stats["unknown"] += 1
            err = outcome.get("error", "no_outcome")
            stats["errors"][err] = stats["errors"].get(err, 0) + 1
    log_fn("check-host.one Iran: %d host:port tested: %d reachable, "
           "%d unreachable, %d unknown errors=%s%s"
           % (stats["checked"], stats["reachable"],
              stats["unreachable"], stats["unknown"], stats["errors"],
              " (stopped: 429)" if stats["rate_limited"] else ""))
    return stats


def globalping_status(res):
    """'ok' reachable from Iranian home networks, 'fail' from none
    that answered, else 'unknown' (untested/UDP/no probes)."""
    tested = getattr(res, "gp_tested", 0) or 0
    ok = getattr(res, "gp_ok", 0) or 0
    if tested and ok:
        return "ok"
    if tested and not ok:
        return "fail"
    return "unknown"


def combined_iran_rank(res):
    """Combined Iran score rank (lower = better):
    0 eyeball/home ok, 1 datacenter ok + eyeball unknown,
    2 both unknown, 3 one signal failed (eyeball-all-fail is
    demoted even if datacenter ok; datacenter fail likewise),
    4 both failed."""
    gp = globalping_status(res)
    dc = iran_status(res)
    if gp == "ok":
        return 0
    if (getattr(res, "cho_ok", 0) or 0) > 0 and gp != "fail":
        return 1
    if gp == "unknown" and dc == "ok":
        return 1
    if gp == "unknown" and dc == "unknown":
        return 2
    if gp == "fail" and dc == "fail":
        return 4
    return 3


def annotate_globalping_reachability(
        clean, risky=None, opener=None, log_fn=None, clock=None,
        sleep_fn=None, deadline_seconds=GLOBALPING_DEADLINE_SECONDS,
        max_checks=GLOBALPING_MAX, workers=GLOBALPING_WORKERS,
        probes=GLOBALPING_PROBES,
        poll_timeout=GLOBALPING_POLL_TIMEOUT,
        poll_interval=GLOBALPING_POLL_INTERVAL,
        candidates=None, reset=True):
    """Eyeball stage; stamps gp_ok/gp_tested on every usable result
    sharing the tested host:port. Failures stay unknown.
    `candidates`/`reset=False` support batched qualification."""
    log_fn = log_fn or log
    clock = clock or time.time
    sleep_fn = sleep_fn or time.sleep
    usable = list(clean) + list(risky or [])
    if reset:
        for res in usable:
            res.gp_ok = 0
            res.gp_tested = 0
    stats = {"checked": 0, "reachable": 0, "unreachable": 0,
             "unknown": 0, "rate_limited": False, "errors": {}}
    if candidates is None:
        candidates = select_iran_check_candidates(clean, risky,
                                                  limit=max_checks)
    else:
        candidates = list(candidates)[:max_checks]
    if not candidates:
        return stats
    deadline = clock() + deadline_seconds
    stop = threading.Event()
    limiter = _CreateLimiter(GLOBALPING_CREATE_DELAY, clock, sleep_fn)

    def run_one(res):
        if stop.is_set() or clock() > deadline:
            return res, {"ok": 0, "tested": 0, "error": "deadline"}
        try:
            outcome = globalping_tcp(
                res.config.host, res.config.port, opener=opener,
                deadline=deadline, clock=clock, sleep_fn=sleep_fn,
                probes=probes, poll_timeout=poll_timeout,
                poll_interval=poll_interval, limiter=limiter)
        except GlobalpingRateLimited:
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
            except GlobalpingRateLimited:
                stats["rate_limited"] = True
                continue
            except Exception:
                continue
            outcomes[(core.norm_host(res.config.host),
                      res.config.port)] = outcome
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for res in usable:
        outcome = outcomes.get((core.norm_host(res.config.host),
                                res.config.port))
        if outcome and outcome.get("tested"):
            res.gp_ok = outcome["ok"]
            res.gp_tested = outcome["tested"]
            res.gp_network = outcome.get("network", "eyeball")
    for res in candidates:
        outcome = outcomes.get((core.norm_host(res.config.host),
                                res.config.port))
        if outcome and outcome.get("tested"):
            stats["checked"] += 1
            if outcome["ok"]:
                stats["reachable"] += 1
            else:
                stats["unreachable"] += 1
        else:
            stats["unknown"] += 1
            err = (outcome or {}).get("error", "no_outcome")
            stats["errors"][err] = stats["errors"].get(err, 0) + 1
    log_fn("Globalping Iran: %d host:port tested: %d reachable, "
           "%d unreachable, %d unknown errors=%s%s"
           % (stats["checked"], stats["reachable"],
              stats["unreachable"], stats["unknown"], stats["errors"],
              " (stopped: 429 rate-limit)" if stats["rate_limited"]
              else ""))
    return stats


# ---------------------------------------------------------------------------
# Telegram top-list quality: sorting + ASN diversity + slow filter
# ---------------------------------------------------------------------------

def usable_tier(res):
    """Legacy helper: 0 speed measured, 1 speed unknown/failed,
    2 very slow tunnel latency. Final ordering does not put this
    before Iran evidence."""
    if getattr(res, "speed_status", "") == "ok":
        return 0
    if res.latency_ms and res.latency_ms > SLOW_MS:
        return 2
    return 1

def sort_usable(results):
    """Final ranking.

    1) Iran reachability evidence (home-network ok, then datacenter
       ok, then unknown, then failed signals) when probing ran
    2) recommendation tier (decent plain TCP+TLS first, proven
       weak last, proven-strong non-plain above ordinary fill)
    3) quality score: sustained throughput, YouTube/HTTPS, real
       delay, source/freshness tiebreaks, shared-server penalty

    Muse endpoint status, Muse launch country, clean/risky and
    hosting flags are deliberately ignored.
    """
    results = annotate_shared_penalty(list(results))
    return sorted(results, key=lambda r: (
        combined_iran_rank(r),
        -round(evidence_score(r) / 30.0),
        recommended_key(r),
        -evidence_score(r),
        -candidate_score(r),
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
    """Kept behind alternatives in the top 10: proven unreachable
    from Iranian probes or Cloudflare-fronted WS. A failed speed
    measurement is also penalised once finalists have been tested.
    Muse/country/hosting status is not a penalty."""
    return (is_cloudflare_fronted(res.config)
            or is_proven_weak(res)
            or iran_status(res) == "fail"
            or globalping_status(res) == "fail"
            or getattr(res, "speed_status", "unknown") == "failed")

def is_reality_tcp(res):
    return (config_security(res.config) == "reality"
            and config_transport(res.config) == "tcp")


def pattern_bucket(res):
    cfg = res.config
    host_type = "ip" if _is_ip(_domain_of(cfg.host)) else "domain"
    port_class = "443" if cfg.port == 443 else "other"
    return (config_transport(cfg), config_security(cfg) or cfg.protocol,
            host_type, port_class)


def _diversity_cap_hit(res, counts):
    cfg = res.config
    transport = config_transport(cfg)
    if config_security(cfg) == "reality" and counts["reality"] >= TOP_MAX_REALITY:
        return True
    if transport in ("ws", "httpupgrade", "xhttp") and counts["ws"] >= TOP_MAX_WS:
        return True
    if transport == "grpc" and counts["grpc"] >= TOP_MAX_GRPC:
        return True
    if (transport in ("ws", "httpupgrade", "xhttp", "grpc")
            and counts["tls_transport"] >= TOP_MAX_TLS_TRANSPORT):
        return True
    if counts["bucket"].get(pattern_bucket(res), 0) >= TOP_MAX_PATTERN_BUCKET:
        return True
    return False


def _diversity_count(res, counts):
    cfg = res.config
    transport = config_transport(cfg)
    if config_security(cfg) == "reality":
        counts["reality"] += 1
    if transport in ("ws", "httpupgrade", "xhttp"):
        counts["ws"] += 1
    if transport == "grpc":
        counts["grpc"] += 1
    if transport in ("ws", "httpupgrade", "xhttp", "grpc"):
        counts["tls_transport"] += 1
    bucket = pattern_bucket(res)
    counts["bucket"][bucket] = counts["bucket"].get(bucket, 0) + 1


def select_top(items, limit=TOP_N, max_per_asn=TOP_MAX_PER_ASN,
               max_non_plain=None):
    """Diversified top list from usable results.

    Dedups by exit IP, caps each exit ASN/org+country at
    max_per_asn, and keeps penalised configs behind good
    alternatives. Penalised configs fill the tail only when needed
    to reach the requested limit. Returns (shown, hidden_count)."""
    ordered = sort_usable(items)
    seen_ips = set()
    seen_host_port = set()
    non_plain = 0
    per_asn = {}
    reality_tcp = 0
    div_counts = {"reality": 0, "ws": 0, "grpc": 0,
                  "tls_transport": 0, "bucket": {}}
    good, penalised, overflow_good, overflow_penalised = [], [], [], []
    for res in ordered:
        host_port = (core.norm_host(res.config.host), res.config.port)
        if host_port in seen_host_port:
            continue
        seen_host_port.add(host_port)
        if res.exit_ip:
            if res.exit_ip in seen_ips:
                continue
            seen_ips.add(res.exit_ip)
        # Hard cap on non-plain shapes in the qualified list: they
        # may only fill up to max_non_plain slots, never crowd out
        # plain TCP/TLS, and excess does not backfill past the cap.
        if (max_non_plain is not None
                and pattern_tier(res.config) >= 2
                and non_plain >= max_non_plain):
            continue
        key = asn_key(res)
        if per_asn.get(key, 0) >= max_per_asn:
            (overflow_penalised if is_top_penalised(res)
             else overflow_good).append(res)
            continue
        # Cap Reality-TCP share of the shown list; excess goes to
        # overflow and only fills when no alternatives exist.
        if is_reality_tcp(res) and reality_tcp >= TOP_MAX_REALITY_TCP:
            (overflow_penalised if is_top_penalised(res)
             else overflow_good).append(res)
            continue
        # Transport/security/host/port diversity caps: Iran probes
        # do not predict the user's ISP handshake, so no single
        # shape may fill the list. Excess is overflow backfill.
        if pattern_tier(res.config) >= 2 and _diversity_cap_hit(res, div_counts):
            (overflow_penalised if is_top_penalised(res)
             else overflow_good).append(res)
            continue
        per_asn[key] = per_asn.get(key, 0) + 1
        if pattern_tier(res.config) >= 2:
            non_plain += 1
        _diversity_count(res, div_counts)
        if is_reality_tcp(res):
            reality_tcp += 1
        if is_top_penalised(res):
            penalised.append(res)
        else:
            good.append(res)
    shown = good[:limit]
    # Diversity is a preference, not a reason to return fewer than
    # the requested 10 when enough distinct exit IPs exist. But
    # backfill must respect the caps while alternatives remain:
    # plain overflow order let capped Reality configs refill the
    # list ahead of capped WS ones (6 Reality in a top 10).
    def _cap_exceeded(res):
        counts = {"reality": 0, "ws": 0, "grpc": 0,
                  "tls_transport": 0, "bucket": {}}
        for r in shown:
            _diversity_count(r, counts)
        if is_reality_tcp(res) and sum(
                1 for r in shown if is_reality_tcp(r)) \
                >= TOP_MAX_REALITY_TCP:
            return True
        return (pattern_tier(res.config) >= 2
                and _diversity_cap_hit(res, counts))

    for pool in (overflow_good, penalised, overflow_penalised):
        # Two passes per pool: cap-respecting first, then any.
        for respect_caps in (True, False):
            for res in pool:
                if len(shown) >= limit:
                    break
                if res in shown:
                    continue
                if respect_caps and _cap_exceeded(res):
                    continue
                if (max_non_plain is not None
                        and pattern_tier(res.config) >= 2
                        and sum(1 for r in shown
                                if pattern_tier(r.config) >= 2)
                        >= max_non_plain):
                    continue
                shown.append(res)
    shown = sort_usable(shown)
    return shown, max(0, len(items) - len(shown))


def has_positive_iran_evidence(res):
    if (getattr(res, "gp_ok", 0) or 0) > 0:
        return True
    if ((getattr(res, "cho_ok", 0) or 0) > 0
            and globalping_status(res) != "fail"):
        return True
    return ((getattr(res, "iran_ok", 0) or 0) > 0
            and globalping_status(res) != "fail")


def _strong_probe_evidence(ok, tested):
    """Majority evidence: 3/5, 3/4, 4/5, or unanimous >=2.
    A single success (1/2, 1/5) proved meaningless on the user's
    ISP, so it never qualifies a config by itself."""
    ok = int(ok or 0); tested = int(tested or 0)
    return bool(tested >= 2 and ok * 2 > tested
                and (ok >= 3 or ok == tested))


def evidence_score(res):
    """Strength of Iran evidence for ranking within a pattern tier:
    eyeball majority ratio dominates, TLS handshake corroboration
    next, datacenter last. Untested TLS is neutral, failed TLS
    (tested, none ok) is a strong negative."""
    score = 0.0
    gp_t = int(getattr(res, "gp_tested", 0) or 0)
    if gp_t:
        score += 60.0 * (getattr(res, "gp_ok", 0) or 0) / gp_t
    tls_t = int(getattr(res, "tls_tested", 0) or 0)
    if tls_t:
        ratio = (getattr(res, "tls_ok", 0) or 0) / tls_t
        score += 40.0 * ratio if ratio else -40.0
    dc_t = int(getattr(res, "iran_tested", 0) or 0)
    if dc_t:
        score += 10.0 * (getattr(res, "iran_ok", 0) or 0) / dc_t
    cho_t = int(getattr(res, "cho_tested", 0) or 0)
    if cho_t:
        score += 30.0 * (getattr(res, "cho_ok", 0) or 0) / cho_t
    return score


def _raw_effective_speed(res):
    sustained = getattr(res, "sustained_mbps", -1)
    if sustained is not None and sustained >= 0:
        return float(sustained)
    speed = getattr(res, "speed_mbps", -1)
    return float(speed) if speed is not None and speed >= 0 else -1.0


def effective_speed(res):
    """Sustained speed when measured, else burst speed, sanity-
    clamped to core.MAX_REPORTED_MBPS. Ranking/reporting must
    never see the ~99Mbps payload-saturation artifact (or an
    inf/nan from a near-zero elapsed time) as a precise rate:
    above the cap every config is simply ">= cap" and delay /
    quality decide between them."""
    return core.clamp_reported_mbps(_raw_effective_speed(res))[0]


def speed_is_capped(res):
    """True when the effective speed hit the sanity cap (flagged
    at measurement time, or a raw/legacy value above the cap)."""
    if getattr(res, "sustained_mbps", -1) is not None \
            and getattr(res, "sustained_mbps", -1) >= 0:
        if getattr(res, "sustained_capped", False):
            return True
    elif getattr(res, "speed_capped", False):
        return True
    return core.clamp_reported_mbps(_raw_effective_speed(res))[1]


def _reported_mbps(value):
    """Payload-safe speed: clamped to the sanity cap, or None
    when unmeasured. Synthetic/legacy results bypassing
    measure_* must not leak ~99Mbps (or inf) into payloads."""
    try:
        raw = float(value)
    except (TypeError, ValueError):
        return None
    if raw < 0:
        return None
    return round(core.clamp_reported_mbps(raw)[0], 3)


def is_deep_tested(res):
    """Deep test completed with a usability result (ranking
    sense). Funnel counting uses _deep_stats instead: attempted
    is the denominator there."""
    return getattr(res, "usability_status", "unknown") == "ok"


def _deep_attempted(res):
    return bool(getattr(res, "deep_attempted", False)
                or getattr(res, "usability_status", "unknown")
                in ("ok", "failed", "running"))


def _deep_stats(pool):
    """Consistent deep-test funnel counters from ONE population.

    deep_tested = attempted (ok + failed + still-running/
    abandoned at a stage deadline); every deep_*_ok/ge/weak
    count is a subset of that same attempted set, so
    deep_youtube_ok can never exceed deep_tested again (live
    2026-12-27: 60 > 52, because youtube_ok was counted over
    the whole pool -- including in-flight attempts whose
    usability_status was not yet "ok" -- while deep_tested
    counted only completed-ok)."""
    attempted = [r for r in pool if _deep_attempted(r)]
    ok = [r for r in attempted
          if getattr(r, "usability_status", "unknown") == "ok"]
    return {
        "deep_tested": len(attempted),
        "deep_ok": len(ok),
        "deep_failed": sum(
            1 for r in attempted
            if getattr(r, "usability_status", "unknown") == "failed"),
        "deep_running": sum(
            1 for r in attempted
            if getattr(r, "usability_status", "unknown")
            not in ("ok", "failed")),
        "deep_youtube_ok": sum(
            1 for r in attempted if getattr(r, "youtube_ok", False)),
        "deep_https_ok": sum(
            1 for r in attempted if getattr(r, "https_ok", False)),
        "deep_ge5": sum(
            1 for r in ok
            if effective_speed(r) >= PREFERRED_SPEED_MBPS),
        "deep_ge2": sum(
            1 for r in ok
            if effective_speed(r) >= FLOOR_SPEED_MBPS),
        "deep_weak": sum(1 for r in ok if is_proven_weak(r)),
    }


def quality_band(res):
    """0 = YouTube ok + sustained >=5Mbps, 1 = YouTube ok +
    >=2Mbps (or HTTPS ok + >=5 when YouTube itself is blocked),
    2 = usable/unknown, 3 = proven weak.

    Proven weak now includes a measured burst below the 2Mbps
    floor and a failed speed/deep test, not only deep-tested
    configs: previously a plain config bursting 0.3Mbps was
    band 2 and filled the top 10 ahead of proven-strong
    non-plain configs. YouTube failing alone is no longer
    band 3 when general HTTPS works and sustained speed is
    good (exit-IP YouTube blocks are not tunnel weakness);
    YouTube AND HTTPS both failing in the deep test is."""
    speed = effective_speed(res)
    deep = is_deep_tested(res)
    if getattr(res, "usability_status", "unknown") == "failed":
        return 3
    if deep:
        if speed < FLOOR_SPEED_MBPS:
            return 3
        if (not getattr(res, "youtube_ok", False)
                and not getattr(res, "https_ok", False)):
            return 3
        if getattr(res, "youtube_ok", False) \
                and speed >= PREFERRED_SPEED_MBPS:
            return 0
        if getattr(res, "youtube_ok", False) \
                and speed >= FLOOR_SPEED_MBPS:
            return 1
        if getattr(res, "https_ok", False) \
                and speed >= PREFERRED_SPEED_MBPS:
            return 1
        return 2
    if getattr(res, "speed_status", "unknown") == "failed":
        return 3
    if 0 <= speed < FLOOR_SPEED_MBPS:
        return 3
    return 2


def is_proven_weak(res):
    """Measured weak (<2Mbps, failed download/deep test, or
    YouTube+HTTPS both dead): filtered from recommended lists
    whenever a non-weak alternative exists."""
    return quality_band(res) >= 3


def is_proven_strong(res):
    """Deep-tested YouTube+HTTPS with sustained >=5Mbps."""
    return bool(is_deep_tested(res)
                and getattr(res, "youtube_ok", False)
                and getattr(res, "https_ok", False)
                and effective_speed(res) >= PREFERRED_SPEED_MBPS)


def real_delay_ms(res):
    """Best real-delay estimate: deep generate_204 time, else
    download TTFB (SOCKS+TLS+first byte), else geo latency."""
    for field in ("delay_ms", "ttfb_ms", "latency_ms"):
        value = getattr(res, field, -1)
        if value is not None and value >= 0:
            return float(value)
    return -1.0


def _exit_net24(res):
    parts = (getattr(res, "exit_ip", "") or "").split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ""


def annotate_shared_penalty(results):
    """Penalise overloaded/shared patterns within this pool.

    Free public servers are shared by thousands; when many alive
    configs share one exit IP, exit /24, server host or ASN, that
    infrastructure is exactly what collapses under load (and one
    DPI block kills the whole group). Sets res.shared_penalty
    (0..~25, subtracted in quality_score) and res.shared_count.
    Recomputed on whatever pool is being ranked."""
    results = list(results or [])
    counts = {"exit": {}, "net24": {}, "host": {}, "asn": {}}
    for res in results:
        if getattr(res, "exit_ip", ""):
            counts["exit"][res.exit_ip] = \
                counts["exit"].get(res.exit_ip, 0) + 1
        net = _exit_net24(res)
        if net:
            counts["net24"][net] = counts["net24"].get(net, 0) + 1
        host = core.norm_host(res.config.host)
        if host:
            counts["host"][host] = counts["host"].get(host, 0) + 1
        key = asn_key(res)
        if key[0] in ("asn", "org"):
            counts["asn"][key] = counts["asn"].get(key, 0) + 1
    for res in results:
        penalty = 0.0
        shared = 1
        n = counts["exit"].get(getattr(res, "exit_ip", ""), 0)
        if n > 1:
            penalty += min(12.0, 4.0 * math.log2(n))
            shared = max(shared, n)
        n = counts["net24"].get(_exit_net24(res), 0)
        if n > 2:
            penalty += min(10.0, 2.0 * math.log2(n / 2.0))
            shared = max(shared, n)
        n = counts["host"].get(core.norm_host(res.config.host), 0)
        if n > 1:
            penalty += min(8.0, 3.0 * math.log2(n))
            shared = max(shared, n)
        key = asn_key(res)
        n = counts["asn"].get(key, 0) if key[0] in ("asn", "org") else 0
        if n > 8:
            penalty += min(8.0, 2.0 * math.log2(n / 8.0))
            shared = max(shared, n)
        res.shared_penalty = penalty
        res.shared_count = shared
    return results


def quality_score(res):
    """Within-tier quality: sustained throughput (log, burst
    discounted), YouTube/HTTPS, real delay, source/freshness as
    small tiebreaks only, minus shared/overload and previous-run
    penalties. Source (e.g. Telegram) must never outweigh a
    several-x throughput difference, as the old lexicographic
    TG-before-speed ordering did."""
    speed = effective_speed(res)
    score = 0.0
    if speed >= 0:
        if is_deep_tested(res):
            score += 16.0 * math.log2(1.0 + min(speed, 80.0) / 2.0)
        else:
            # Burst is a hint, not sustained throughput: discount
            # and cap it so a 100Mbps burst cannot beat a proven
            # sustained 20Mbps within the same tier.
            score += 10.0 * math.log2(1.0 + min(speed, 25.0) / 2.0)
    else:
        score -= 8.0  # unmeasured
    if is_deep_tested(res):
        if getattr(res, "youtube_ok", False):
            score += 22.0
        else:
            score -= 18.0
        if getattr(res, "https_ok", False):
            score += 10.0
        else:
            score -= 8.0
    delay = real_delay_ms(res)
    if delay >= 0:
        score -= min(30.0, max(0.0, (delay - 150.0) / 45.0))
    score += iran_reachability_score(res.config) / 8.0
    score += min(source_bonus(res.config), 75) / 6.0
    score += freshness_score(res.config) / 3.0
    score += float(getattr(res, "source_success_bonus", 0) or 0) / 4.0
    if getattr(res, "is_previous", False):
        score -= 10.0
    score -= float(getattr(res, "shared_penalty", 0) or 0)
    if is_cloudflare_fronted(res.config):
        score -= 15.0
    return score


def recommendation_tier(res):
    """Cross-pattern tier for shown lists (lower = better).

    Plain TCP+TLS with matching domain SNI / bare-IP no-SNI is
    the only shape proven on میلاد's ISP, so decent plain still
    beats any non-plain. But proven-weak plain sinks below
    everything, unmeasured plain sinks below proven-strong
    non-plain, and proven-strong non-plain (deep YouTube+HTTPS
    >=5Mbps) rises above tier-2/3/4 fill. Reality/WS/gRPC stay
    last unless proven strong, per field evidence."""
    if is_proven_weak(res):
        return 9.0
    base = float(pattern_rank(res.config))
    if base >= 2 and is_proven_strong(res):
        return 1.75
    if base < 2 and effective_speed(res) < 0:
        # Unmeasured plain: still above ordinary non-plain, below
        # proven-strong non-plain for IP/VMess plain shapes.
        return base + 1.25
    if base < 2 and not is_deep_tested(res) \
            and effective_speed(res) < PREFERRED_SPEED_MBPS:
        return base + 0.25
    return base


def recommended_key(res):
    """Sort key for every recommended list (top10/50, alive
    pool, by-country, catalog alive slice): tier, then quality
    score, then real delay, then throughput."""
    delay = real_delay_ms(res)
    return (recommendation_tier(res), -quality_score(res),
            delay if delay >= 0 else 1e9,
            -effective_speed(res), pattern_rank(res.config))


def quality_key(res):
    """Sort key: quality band, then sustained speed heavily."""
    return (quality_band(res), -effective_speed(res))


def has_strong_iran_evidence(res):
    # TLS contradiction: handshake tested from Iran eyeball probes
    # and never completed -> TCP openness is not enough.
    if (int(getattr(res, "tls_tested", 0) or 0) >= 2
            and not (getattr(res, "tls_ok", 0) or 0)):
        return False
    if _strong_probe_evidence(getattr(res, "gp_ok", 0),
                              getattr(res, "gp_tested", 0)):
        return True
    # check-host.one majority (mixed eyeball/datacenter Iran
    # servers) rescues weak/unknown Globalping evidence, but never
    # overrides an all-fail eyeball result.
    if (globalping_status(res) != "fail"
            and _strong_probe_evidence(getattr(res, "cho_ok", 0),
                                       getattr(res, "cho_tested", 0))):
        return True
    # TLS/SNI handshake corroboration: at least 2 eyeball TCP
    # successes plus majority TLS handshake success from Iran.
    tls_ok = int(getattr(res, "tls_ok", 0) or 0)
    tls_tested = int(getattr(res, "tls_tested", 0) or 0)
    if ((getattr(res, "gp_ok", 0) or 0) >= 2
            and tls_tested >= 2 and tls_ok >= 2
            and tls_ok * 2 > tls_tested):
        return True
    # Datacenter-only path only when eyeball probes gave no answer
    # at all (not when they answered weakly/negatively).
    if not (getattr(res, "gp_tested", 0) or 0):
        return _strong_probe_evidence(getattr(res, "iran_ok", 0),
                                      getattr(res, "iran_tested", 0))
    return False


def is_strictly_qualified(res):
    """Qualified for the stored top list: working tunnel, positive
    Iran-probe evidence, and a successful measured speed test.
    UDP configs cannot qualify on TCP Iran probes, so they never
    outrank confirmed TCP configs in the strict list."""
    # Speed is a ranking signal, not a hard gate: a working tunnel
    # with strong Iran evidence qualifies even if the bounded
    # download timed out (speed_status failed/unknown sinks in
    # ranking via speed_mbps). Hard-gating on speed starved lists.
    return bool(
        getattr(res, "tunnel_ok", False)
        and has_strong_iran_evidence(res))


def has_top10_evidence(res):
    """Strongest evidence for the top-10 (میلاد: all 10 must ping
    on his ISP): Iran eyeball majority over >=3 probes PLUS
    corroboration (TLS/SNI handshake majority, or a second Iran
    provider majority). 2/2 alone put 4 non-pinging configs in."""
    if int(getattr(res, "tls_tested", 0) or 0) >= 2 and not (getattr(res, "tls_ok", 0) or 0):
        return False
    gp_ok = int(getattr(res, "gp_ok", 0) or 0)
    gp_t = int(getattr(res, "gp_tested", 0) or 0)
    if not (gp_t >= 3 and gp_ok >= 2 and gp_ok * 2 > gp_t):
        return False
    tls_ok = int(getattr(res, "tls_ok", 0) or 0)
    tls_t = int(getattr(res, "tls_tested", 0) or 0)
    if tls_t >= 2 and tls_ok >= 2 and tls_ok * 2 > tls_t:
        return True
    if _strong_probe_evidence(getattr(res, "cho_ok", 0), getattr(res, "cho_tested", 0)):
        return True
    if _strong_probe_evidence(getattr(res, "iran_ok", 0), getattr(res, "iran_tested", 0)):
        return True
    return False


def server_credential_hash(res_or_raw):
    """Hash of protocol+host+port+credential (name/fragment and
    query order ignored) for cross-run duplicate detection."""
    cfg = getattr(res_or_raw, "config", None)
    if cfg is not None:
        key = "|".join(str(x) for x in cfg.dedup_key())
    else:
        raw = str(res_or_raw or "").split("#")[0]
        parsed = core.parse_config(raw)
        key = ("|".join(str(x) for x in parsed.dedup_key())
               if parsed is not None else raw)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def annotate_previous(results, state, now_ts=None):
    """Mark configs shown in previous runs (state shown_history /
    configs sent_count) so fresh configs rank first and repeats
    only fill, labelled قبلی/تکراری."""
    now_ts = time.time() if now_ts is None else now_ts
    history = {}
    for entry in (state or {}).get("shown_history") or []:
        if isinstance(entry, dict) and entry.get("hash"):
            history[entry["hash"]] = _safe_float(entry.get("ts"))
    configs = (state or {}).get("configs")
    for h, entry in (configs.items() if isinstance(configs, dict) else []):
        if isinstance(entry, dict) \
                and _safe_float(entry.get("sent_count")) > 0:
            history.setdefault(h, _safe_float(entry.get("last_seen")))
    cutoff = now_ts - 72 * 3600
    marked = 0
    for res in results:
        ts = max(history.get(server_credential_hash(res), 0),
                 history.get(config_hash(res), 0))
        res.is_previous = bool(ts and ts >= cutoff)
        res.is_fresh = not res.is_previous
        marked += 1 if res.is_previous else 0
    return marked


def select_strict_top(items, limit=TOP_N):
    """Return (shown, hidden, mode, qualified_count).

    If any strictly qualified configs exist, return only those
    (fewer than `limit` rather than padding with Iran-unreachable,
    Iran-unknown, or speed-failed configs). Only when zero qualify
    fall back to the best available working configs, explicitly
    marked by mode='fallback_unknown'.
    """
    items = list(items)
    qualified = [r for r in items if is_strictly_qualified(r)]
    if qualified:
        # Top-10 gate (میلاد: 10/10 must ping; do not pad): only
        # strongest-evidence, usable-quality configs. Fewer than
        # `limit` honest configs beats weak-evidence filler.
        strong = [r for r in qualified
                  if has_top10_evidence(r) and quality_band(r) < 3
                  and effective_speed(r) >= FLOOR_SPEED_MBPS]
        if not strong:
            # Weak (<2Mbps) only when there is no alternative at
            # all; never pad a list that has strong configs.
            strong = [r for r in qualified if has_top10_evidence(r)]
        # Fresh first; previous-run configs only fill remaining
        # slots (labelled in payload/bot).
        fresh = [r for r in strong if not getattr(r, "is_previous", False)]
        previous = [r for r in strong if getattr(r, "is_previous", False)]
        shown, _h = select_top(fresh, limit=limit,
                               max_non_plain=TOP_MAX_NON_PLAIN)
        if len(shown) < limit:
            fill, _h2 = select_top(previous, limit=limit - len(shown),
                                   max_non_plain=TOP_MAX_NON_PLAIN)
            shown = sort_usable(shown) + sort_usable(fill)
        return shown, max(0, len(items) - len(shown)), "qualified", len(qualified)
    working = [r for r in items if getattr(r, "tunnel_ok", False)]
    pool = working or items
    # In fallback, still exclude proven Iran-fail/speed-fail when
    # any less-bad alternative exists.
    less_bad = [r for r in pool
                if iran_status(r) != "fail"
                and globalping_status(r) != "fail"
                and getattr(r, "speed_status", "unknown") != "failed"]
    shown, _hidden = select_top(less_bad or pool, limit=limit)
    return shown, max(0, len(items) - len(shown)), "fallback_unknown", 0


def host_port_key(res):
    return (core.norm_host(res.config.host), res.config.port)


def _qualified_distinct_count(items, plain_only=False):
    """Distinct qualified by server host:port (and exit IP)."""
    seen = set()
    count = 0
    for res in items:
        if not is_strictly_qualified(res):
            continue
        if plain_only and pattern_tier(res.config) >= 2:
            continue
        key = (host_port_key(res), res.exit_ip or "")
        if key not in seen:
            seen.add(key)
            count += 1
    return count


def _apply_iran_evidence(pool, cache):
    for res in pool:
        values = cache.get(host_port_key(res))
        if values:
            (res.iran_ok, res.iran_tested, res.gp_ok, res.gp_tested,
             res.tls_ok, res.tls_tested) = values


def _select_probe_batch(pool, dc_tested, gp_tested, dc_budget,
                        gp_budget, limit, cho_tested=frozenset(),
                        cho_budget=0):
    """Next speed-passing TCP batch for Iran probing (pipeline order:
    foreign TCP/tunnel ping -> foreign speed -> Iran ping last)."""
    candidates = []
    seen = set()
    # Countries still short of qualified plain configs get probe
    # priority, so batches fill country lists instead of spending
    # the whole probe budget on one exit country.
    qualified_by_country = {}
    for r in pool:
        if is_strictly_qualified(r):
            cc = (r.country or "").upper()
            qualified_by_country[cc] = qualified_by_country.get(cc, 0) + 1

    def country_need(r):
        cc = (r.country or "").upper()
        if cc not in COUNTRY_CODES:
            return 1
        return 0 if qualified_by_country.get(cc, 0) < \
            COUNTRY_TARGET_PER_COUNTRY else 1

    ordered = sorted(
        [r for r in pool
         if r.config.protocol not in UDP_PROTOCOLS
         and getattr(r, "speed_status", "") == "ok"
         and not has_top10_evidence(r)],
        key=lambda r: (recommendation_tier(r), country_need(r),
                       -evidence_score(r), -quality_score(r),
                       -candidate_score(r)))
    for res in ordered:
        key = host_port_key(res)
        if key in seen:
            continue
        # check-host only runs for candidates Globalping has not
        # answered (dc_batch filter below); requiring that here
        # prevents the infinite empty-batch loop that burned the
        # whole deadline after the first probe batch (51,917
        # no-op batches, only 30 speed-tested of 600 pool).
        needs_dc = (dc_budget > 0 and key not in dc_tested
                    and globalping_status(res) != "fail")
        needs_gp = gp_budget > 0 and key not in gp_tested
        needs_cho = cho_budget > 0 and key not in cho_tested
        if needs_dc or needs_gp or needs_cho:
            seen.add(key)
            candidates.append(res)
    return _round_robin_by_source(candidates, limit)


def select_deep_candidates(pool, cap=DEEP_TEST_MAX):
    """Deep-test pool: who gets YouTube/HTTPS + sustained test.

    Previously: 60 configs, plain-then-Telegram-then-burst-speed,
    so a slow Telegram plain config took a slot from a fast
    non-Telegram one and most shown configs were never deep
    tested at all. Now up to `cap`, ranked by recommendation
    tier/quality, deduped by server host:port, capped per exit
    IP / exit /24 / ASN / country so one overloaded shared
    server cannot eat the pool, with pattern reserves (plain
    dominates, tier-2 gets a slice, WS/gRPC/Reality a small
    discovery slice). Speed-failed/unknown plain configs are
    eligible: the deep test measures sustained speed itself, so
    a transient burst failure must not exclude a plain config.
    Proven-weak burst (<1Mbps) non-plain configs are skipped
    while alternatives exist."""
    if cap <= 0:
        return []
    pool = annotate_shared_penalty(list(pool or []))
    candidates = [
        r for r in pool
        if getattr(r, "tunnel_ok", False)
        and not is_deep_tested(r)
        and getattr(r, "usability_status", "unknown") != "failed"]
    # Skip proven-hopeless burst unless plain (deep may rescue).
    hopeless = [r for r in candidates
                if pattern_tier(r.config) >= 2
                and 0 <= effective_speed(r) < 1.0]
    if len(candidates) - len(hopeless) >= min(cap, 20):
        candidates = [r for r in candidates if r not in hopeless]
    ordered = sorted(candidates, key=lambda r: (
        recommendation_tier(r), -quality_score(r),
        -candidate_score(r)))
    selected, chosen = [], set()
    counts = {"host_port": {}, "exit": {}, "net24": {},
              "asn": {}, "country": {}}

    def caps_ok(res, relaxed=False):
        if host_port_key(res) in counts["host_port"]:
            return False
        if relaxed:
            return True
        if res.exit_ip and counts["exit"].get(res.exit_ip, 0) >= 2:
            return False
        net = _exit_net24(res)
        if net and counts["net24"].get(net, 0) >= 4:
            return False
        key = asn_key(res)
        if key[0] in ("asn", "org") and counts["asn"].get(
                key, 0) >= max(4, cap // 10):
            return False
        cc = (res.country or "").upper()
        if cc and counts["country"].get(cc, 0) >= max(8, cap // 4):
            return False
        return True

    def take(res, relaxed=False):
        if len(selected) >= cap or id(res) in chosen:
            return False
        if not caps_ok(res, relaxed=relaxed):
            return False
        chosen.add(id(res))
        selected.append(res)
        counts["host_port"][host_port_key(res)] = 1
        if res.exit_ip:
            counts["exit"][res.exit_ip] = \
                counts["exit"].get(res.exit_ip, 0) + 1
        net = _exit_net24(res)
        if net:
            counts["net24"][net] = counts["net24"].get(net, 0) + 1
        key = asn_key(res)
        if key[0] in ("asn", "org"):
            counts["asn"][key] = counts["asn"].get(key, 0) + 1
        cc = (res.country or "").upper()
        if cc:
            counts["country"][cc] = counts["country"].get(cc, 0) + 1
        return True

    def take_until(items, limit):
        for res in items:
            if len(selected) >= min(cap, limit):
                break
            take(res)

    plain_domain = [r for r in ordered
                    if pattern_tier(r.config) == 0]
    plain = [r for r in ordered if pattern_tier(r.config) < 2]
    tier2 = [r for r in ordered if pattern_tier(r.config) == 2]
    # Reserves: domain plain 45%, all plain 75%, tier-2 90%,
    # remainder discovery (WS/gRPC/Reality) / backfill.
    take_until(plain_domain, max(1, int(cap * 0.45 + 0.999)))
    take_until(plain, max(len(selected), int(cap * 0.75 + 0.999)))
    take_until(tier2, max(len(selected), int(cap * 0.90 + 0.999)))
    take_until(ordered, cap)
    # Relax diversity caps rather than deep-test fewer configs.
    for res in ordered:
        if len(selected) >= cap:
            break
        take(res, relaxed=True)
    return selected



def qualify_candidates(usable, speed_fn, iran_fn, globalping_fn,
                       tls_fn=None, tls_max=GLOBALPING_TLS_MAX,
                       cho_fn=None, cho_max=CHECKHOST_ONE_MAX,
                       target=QUALIFICATION_TARGET,
                       pool_cap=QUALIFICATION_POOL_CAP,
                       batch_size=QUALIFICATION_BATCH_SIZE,
                       iran_max=IRAN_CHECK_MAX,
                       globalping_max=GLOBALPING_MAX,
                       probe_batch_size=GLOBALPING_BATCH_SIZE,
                       retry_cap=SPEED_RETRY_CAP,
                       usability_fn=None,
                       plain_target=QUALIFICATION_PLAIN_TARGET,
                       deadline=None, clock=None, log_fn=None):
    """Iteratively qualify configs until `target` or budgets end.

    Speed is measured first in source-representative batches. Only
    speed-ok configs spend Iran-probe budget, in batches of
    `probe_batch_size`, alternating to the next speed batch when
    the current speed-ok pool has been probed. Evidence is reused
    by host:port. External probe caps are hard ceilings and a
    rate-limit response disables that probe type for the run.
    """
    clock = clock or time.time
    log_fn = log_fn or log
    # Interleave within each pattern tier by exit country + source,
    # so speed batches cover many countries/sources early instead
    # of one country's configs filling the first batches.
    def _interleave(items):
        groups = {}
        for r in items:
            key = ((r.country or "").upper(), source_id(r))
            groups.setdefault(key, []).append(r)
        out, depth = [], 0
        while len(out) < len(items):
            progressed = False
            for group in groups.values():
                if depth < len(group):
                    out.append(group[depth]); progressed = True
            if not progressed:
                break
            depth += 1
        return out
    _selected_pool = select_finalists(list(usable), cap=pool_cap)
    # Rank within tier before interleaving: the old interleave
    # destroyed candidate order, so a weak source's first config
    # speed-tested before a strong source's second. VMess plain
    # (pattern_rank .5/1.5) also gets its own bucket below
    # VLESS/Trojan plain instead of flooding tier 0/1.
    _selected_pool = annotate_shared_penalty(_selected_pool)
    _selected_pool.sort(key=lambda r: (
        pattern_rank(r.config), -candidate_score(r),
        r.latency_ms if r.latency_ms >= 0 else 1e9))
    pool = []
    # Bucket by the ranks actually present (0, 0.25 implicit-SNI
    # domain, 0.5 VMess domain, 0.75, 1, 1.5, 2, 3, 4): a fixed
    # tuple silently dropped any config whose rank was not
    # listed from the whole qualification pool.
    for _rank in sorted({pattern_rank(r.config)
                         for r in _selected_pool}):
        pool += _interleave(
            [r for r in _selected_pool
             if pattern_rank(r.config) == _rank])
    # Speed-phase quotas: VMess-plain and WS/gRPC/Reality floods
    # must not consume the whole speed cap before tier-2/plain
    # alternatives are measured. Excess moves to the tail (deep
    # selection still sees the whole pool).
    _head, _tail, _vmess, _weak_pattern = [], [], 0, 0
    for _res in pool:
        if len(_head) >= SPEED_PHASE_MAX:
            _tail.append(_res)
        elif pattern_tier(_res.config) < 2 \
                and _res.config.protocol == "vmess" and _vmess >= 240:
            _tail.append(_res)
        elif pattern_tier(_res.config) >= 3 and _weak_pattern >= 60:
            _tail.append(_res)
        else:
            _head.append(_res)
            if pattern_tier(_res.config) < 2 \
                    and _res.config.protocol == "vmess":
                _vmess += 1
            if pattern_tier(_res.config) >= 3:
                _weak_pattern += 1
    pool = _head + _tail
    for res in pool:
        res.iran_ok = getattr(res, "iran_ok", 0) or 0
        res.iran_tested = getattr(res, "iran_tested", 0) or 0
        res.gp_ok = getattr(res, "gp_ok", 0) or 0
        res.gp_tested = getattr(res, "gp_tested", 0) or 0
        res.tls_ok = getattr(res, "tls_ok", 0) or 0
        res.tls_tested = getattr(res, "tls_tested", 0) or 0
        res.cho_ok = getattr(res, "cho_ok", 0) or 0
        res.cho_tested = getattr(res, "cho_tested", 0) or 0
        res.cho_eyeball_ok = getattr(res, "cho_eyeball_ok", 0) or 0
        res.cho_eyeball_tested = \
            getattr(res, "cho_eyeball_tested", 0) or 0
        if not getattr(res, "speed_status", ""):
            res.speed_status = "unknown"
    cache = {}
    dc_tested, gp_tested, tls_tested = set(), set(), set()
    for res in pool:
        if res.iran_tested or res.gp_tested or res.tls_tested:
            cache[host_port_key(res)] = (
                res.iran_ok, res.iran_tested, res.gp_ok, res.gp_tested,
                res.tls_ok, res.tls_tested)
            if res.tls_tested:
                tls_tested.add(host_port_key(res))
            if res.iran_tested:
                dc_tested.add(host_port_key(res))
            if res.gp_tested:
                gp_tested.add(host_port_key(res))
    _apply_iran_evidence(pool, cache)

    stats = {
        "pool": len(pool), "target": target, "qualified": 0,
        "plain_qualified": 0, "plain_target": plain_target,
        "pool_plain": sum(1 for r in pool
                          if pattern_tier(r.config) < 2),
        "pool_sources": len({source_id(r) for r in pool}),
        "pool_plain_sources": len({source_id(r) for r in pool
                                   if pattern_tier(r.config) < 2}),
        "country_counts": {},
        "batches": 0, "speed_batches": 0, "probe_batches": 0,
        "speed_tested": 0, "speed_ok": 0, "speed_failed": 0,
        "speed_retried": 0, "speed_retry_ok": 0,
        "iran_checked": 0, "iran_reachable": 0,
        "iran_unreachable": 0, "iran_unknown": 0,
        "iran_nodes": 0, "iran_rate_limited": False,
        "gp_checked": 0, "gp_reachable": 0,
        "gp_unreachable": 0, "gp_unknown": 0,
        "gp_rate_limited": False, "gp_errors": {},
        "tls_checked": 0, "tls_reachable": 0, "tls_unreachable": 0,
        "tls_unknown": 0, "tls_rate_limited": False, "tls_errors": {},
        "cho_checked": 0, "cho_reachable": 0, "cho_unreachable": 0,
        "cho_unknown": 0, "cho_rate_limited": False, "cho_errors": {},
        "exclusion_reasons": {}, "iran_probed": 0,
        "iran_top100_selected": 0, "iran_top100_tested": 0,
        "iran_passed": 0, "speed_passed": 0,
        "deep_tested": 0, "deep_ok": 0, "deep_failed": 0,
        "deep_running": 0,
        "deep_youtube_ok": 0, "deep_https_ok": 0,
        "deep_weak": 0,
        "deep_ge5": 0, "deep_ge2": 0,
    }
    dc_spent = gp_spent = tls_spent = cho_spent = 0
    retries = speed_index = 0
    cho_tested, cho_cache = set(), {}
    for res in pool:
        if res.cho_tested:
            cho_tested.add(host_port_key(res))
            cho_cache[host_port_key(res)] = (
                res.cho_ok, res.cho_tested, res.cho_eyeball_ok,
                res.cho_eyeball_tested)

    def time_left():
        return deadline is None or clock() < deadline

    def refresh_qualified():
        _apply_iran_evidence(pool, cache)
        for res in pool:
            values = cho_cache.get(host_port_key(res))
            if values:
                (res.cho_ok, res.cho_tested, res.cho_eyeball_ok,
                 res.cho_eyeball_tested) = values
        stats["qualified"] = _qualified_distinct_count(pool)
        stats["plain_qualified"] = _qualified_distinct_count(
            pool, plain_only=True)
        return stats["qualified"]

    def country_coverage():
        counts = {}
        seen = set()
        for res in pool:
            if not is_strictly_qualified(res):
                continue
            key = host_port_key(res)
            if key in seen:
                continue
            seen.add(key)
            cc = (res.country or "").upper()
            if cc in COUNTRY_CODES:
                counts[cc] = counts.get(cc, 0) + 1
        stats["country_counts"] = counts
        return sum(1 for cc in COUNTRY_CODES
                   if counts.get(cc, 0)
                   >= COUNTRY_TARGET_PER_COUNTRY)

    def goal_met():
        """Stop only with enough PLAIN qualified (8 plain + up to 2
        fill = 10), or when 10 qualified and no plain candidate in
        the pool could still qualify. Previously any 10 qualified
        stopped the scan, so plain shapes deeper in the pool were
        never speed/probe tested."""
        if (stats["plain_qualified"] >= plain_target
                and stats["qualified"] >= target
                and country_coverage() >= COUNTRY_TARGET_COUNTRIES):
            return True
        if stats["qualified"] >= 40:
            return True
        if stats["qualified"] >= target and \
                stats["plain_qualified"] >= min(plain_target, 8):
            # Enough qualified pool; country lists fill from it.
            # (Loop otherwise runs to budget/deadline filling
            # scarce countries, which is the desired behaviour
            # while qualified < target.)
            return country_coverage() >= 6
        if stats["qualified"] < target:
            return False
        for res in pool:
            if pattern_tier(res.config) >= 2:
                continue
            if getattr(res, "speed_status", "") == "unknown":
                return False
            if (getattr(res, "speed_status", "") == "ok"
                    and not has_strong_iran_evidence(res)
                    and host_port_key(res) not in gp_tested
                    and host_port_key(res) not in dc_tested):
                return False
        return True

    refresh_qualified()
    iran_top100 = []
    speed_phase_done = False

    def select_iran_top100():
        """100 best speed-passed: plain TLS first, scarce-country
        next, then foreign speed. Only these get Iran ping."""
        qualified_by_country = {}
        for r in pool:
            if is_strictly_qualified(r):
                cc = (r.country or "").upper()
                qualified_by_country[cc] = qualified_by_country.get(cc, 0) + 1
        def country_need(r):
            cc = (r.country or "").upper()
            if cc not in COUNTRY_CODES:
                return 1
            return 0 if qualified_by_country.get(cc, 0) < COUNTRY_TARGET_PER_COUNTRY else 1
        ordered = sorted(
            [r for r in pool if r.speed_status == "ok"
             and r.config.protocol not in UDP_PROTOCOLS],
            key=lambda r: (recommendation_tier(r), country_need(r),
                           -quality_score(r), -candidate_score(r)))
        out, seen = [], set()
        for r in ordered:
            key = host_port_key(r)
            if key in seen:
                continue
            seen.add(key); out.append(r)
            if len(out) >= IRAN_TOP100:
                break
        return out

    deep_done = [False]

    def run_deep_phase():
        """Sustained-speed + YouTube/HTTPS real-delay test on the
        best candidates before Iran probing, so probe budget and
        shown lists go to configs that can actually load video."""
        if deep_done[0] or usability_fn is None:
            return
        deep_done[0] = True
        batch = select_deep_candidates(pool, cap=DEEP_TEST_MAX)
        if batch and time_left():
            usability_fn(batch)
        stats.update(_deep_stats(pool))
        log_fn("Deep usability: tested=%d ok=%d failed=%d "
               "running=%d youtube_ok=%d https_ok=%d "
               "ge5=%d ge2=%d weak=%d"
               % (stats["deep_tested"], stats["deep_ok"],
                  stats["deep_failed"], stats["deep_running"],
                  stats["deep_youtube_ok"],
                  stats["deep_https_ok"], stats["deep_ge5"],
                  stats["deep_ge2"], stats["deep_weak"]))

    while time_left():
        dc_budget = 0 if stats["iran_rate_limited"] else max(
            0, iran_max - dc_spent)
        gp_budget = 0 if stats["gp_rate_limited"] else max(
            0, globalping_max - gp_spent)
        cho_budget = 0 if (cho_fn is None
                           or stats["cho_rate_limited"]) else max(
            0, cho_max - cho_spent)
        batch = _select_probe_batch(
            iran_top100, dc_tested, gp_tested, dc_budget, gp_budget,
            probe_batch_size, cho_tested=cho_tested,
            cho_budget=cho_budget) if speed_phase_done else []
        if batch:
            _spent_before = (dc_spent, gp_spent, tls_spent, cho_spent)
            stats["batches"] += 1
            stats["probe_batches"] += 1
            # Globalping (Iranian home/eyeball probes) first: it is
            # the strongest signal and has a usable API budget.
            # check-host runs afterwards, only for candidates still
            # without positive evidence and not home-failed, because
            # its creation limit from shared runner IPs is tiny.
            if gp_budget:
                gp_batch = [
                    r for r in batch
                    if host_port_key(r) not in gp_tested
                    and not has_top10_evidence(r)][:gp_budget]
                if gp_batch and time_left():
                    result = globalping_fn(gp_batch) or {}
                    gp_spent += len(gp_batch)
                    gp_tested.update(host_port_key(r) for r in gp_batch)
                    for key in ("checked", "reachable", "unreachable",
                                "unknown"):
                        stats["gp_" + key] += int(result.get(key, 0))
                    for err, n in (result.get("errors") or {}).items():
                        stats["gp_errors"][err] = (
                            stats["gp_errors"].get(err, 0) + int(n))
                    stats["gp_rate_limited"] = bool(
                        stats["gp_rate_limited"]
                        or result.get("rate_limited"))
                    for res in gp_batch:
                        old = cache.get(host_port_key(res),
                                        (0, 0, 0, 0, 0, 0))
                        cache[host_port_key(res)] = (
                            old[0], old[1], res.gp_ok, res.gp_tested,
                            old[4], old[5])
                    refresh_qualified()
            # TLS/SNI handshake corroboration for candidates with
            # some eyeball TCP success but not yet strong evidence.
            tls_budget = 0 if (tls_fn is None
                               or stats["tls_rate_limited"]) else max(
                0, tls_max - tls_spent)
            if tls_budget:
                tls_batch = []
                seen_tls = set()
                for r in sorted(iran_top100, key=recommended_key):
                    key = host_port_key(r)
                    # Confirm plain-domain candidates even when TCP
                    # evidence is already strong (handshake is the
                    # DPI-relevant step); other patterns only when
                    # TLS could corroborate weak TCP evidence.
                    if (key in seen_tls or key in tls_tested
                            or (getattr(r, "gp_ok", 0) or 0) < 2
                            or has_top10_evidence(r)
                            or not tls_applicable(r.config)):
                        continue
                    seen_tls.add(key)
                    tls_batch.append(r)
                    if len(tls_batch) >= min(tls_budget, 10):
                        break
                if tls_batch and time_left():
                    result = tls_fn(tls_batch) or {}
                    tls_spent += len(tls_batch)
                    tls_tested.update(host_port_key(r) for r in tls_batch)
                    for key in ("checked", "reachable", "unreachable",
                                "unknown"):
                        stats["tls_" + key] += int(result.get(key, 0))
                    for err, n in (result.get("errors") or {}).items():
                        stats["tls_errors"][err] = (
                            stats["tls_errors"].get(err, 0) + int(n))
                    stats["tls_rate_limited"] = bool(
                        stats["tls_rate_limited"]
                        or result.get("rate_limited"))
                    if result.get("rate_limited"):
                        stats["gp_rate_limited"] = True
                    for res in tls_batch:
                        old = cache.get(host_port_key(res),
                                        (0, 0, 0, 0, 0, 0))
                        cache[host_port_key(res)] = (
                            old[0], old[1], old[2], old[3],
                            res.tls_ok, res.tls_tested)
                    refresh_qualified()
            if not time_left():
                break
            dc_budget = 0 if stats["iran_rate_limited"] else max(
                0, iran_max - dc_spent)
            if dc_budget:
                dc_batch = [
                    r for r in batch
                    if host_port_key(r) not in dc_tested
                    and not has_top10_evidence(r)
                    and (not tls_applicable(r.config)
                         or not (getattr(r, "gp_tested", 0) or 0))
                    and globalping_status(r) != "fail"]
                dc_batch = dc_batch[:dc_budget]
                if dc_batch and time_left():
                    result = iran_fn(dc_batch) or {}
                    dc_spent += len(dc_batch)
                    dc_tested.update(host_port_key(r) for r in dc_batch)
                    for key in ("checked", "reachable", "unreachable",
                                "unknown"):
                        stats["iran_" + key] += int(result.get(key, 0))
                    stats["iran_nodes"] = max(
                        stats["iran_nodes"], int(result.get("nodes", 0)))
                    stats["iran_rate_limited"] = bool(
                        stats["iran_rate_limited"]
                        or result.get("rate_limited"))
                    for res in dc_batch:
                        old = cache.get(host_port_key(res), (0, 0, 0, 0, 0, 0))
                        cache[host_port_key(res)] = (
                            res.iran_ok, res.iran_tested, old[2], old[3],
                            old[4], old[5])
                    refresh_qualified()
            # Third provider: rescue still-unqualified candidates
            # (weak/unknown Globalping) within its small budget.
            cho_budget = 0 if (cho_fn is None
                               or stats["cho_rate_limited"]) else max(
                0, cho_max - cho_spent)
            if cho_budget and time_left():
                cho_batch = [
                    r for r in batch
                    if host_port_key(r) not in cho_tested
                    and not has_top10_evidence(r)
                    and globalping_status(r) != "fail"]
                cho_batch.sort(key=lambda r: (
                    0 if (getattr(r, "gp_ok", 0) or 0) >= 2 else 1,
                    recommended_key(r)))
                cho_batch = cho_batch[:cho_budget]
                if cho_batch:
                    result = cho_fn(cho_batch) or {}
                    cho_spent += len(cho_batch)
                    cho_tested.update(
                        host_port_key(r) for r in cho_batch)
                    for key in ("checked", "reachable",
                                "unreachable", "unknown"):
                        stats["cho_" + key] += int(result.get(key, 0))
                    for err, n in (result.get("errors") or {}).items():
                        stats["cho_errors"][err] = (
                            stats["cho_errors"].get(err, 0) + int(n))
                    stats["cho_rate_limited"] = bool(
                        stats["cho_rate_limited"]
                        or result.get("rate_limited"))
                    for res in cho_batch:
                        if res.cho_tested:
                            cho_cache[host_port_key(res)] = (
                                res.cho_ok, res.cho_tested,
                                res.cho_eyeball_ok,
                                res.cho_eyeball_tested)
                    refresh_qualified()
            log_fn(
                "Qualification probe batch %d: qualified=%d/%d "
                "plain=%d/%d gp_checked=%d iran_checked=%d gp_errors=%s"
                % (stats["probe_batches"], stats["qualified"], target,
                   stats["plain_qualified"], plain_target,
                   stats["gp_checked"], stats["iran_checked"],
                   stats["gp_errors"]))
            if (dc_spent, gp_spent, tls_spent, cho_spent) == _spent_before:
                # No provider could test this batch (budgets spent /
                # all already answered): break instead of spinning
                # tens of thousands of empty probe batches.
                log_fn("Probe stage exhausted; stopping qualification")
                break
            continue

        if speed_phase_done:
            break
        # Reserve the deep window: speed batches used to run
        # until the save reserve, leaving deep nothing.
        if (usability_fn is not None and deadline is not None
                and clock() >= deadline - DEEP_RESERVE_SECONDS):
            speed_phase_done = True
            run_deep_phase()
            iran_top100 = select_iran_top100()
            stats["iran_top100_selected"] = len(iran_top100)
            log_fn("Speed phase stopped for deep reserve: "
                   "speed_ok=%d" % sum(
                       1 for r in pool if r.speed_status == "ok"))
            continue
        if speed_index >= min(len(pool), SPEED_PHASE_MAX):
            speed_phase_done = True
            run_deep_phase()
            iran_top100 = select_iran_top100()
            stats["iran_top100_selected"] = len(iran_top100)
            log_fn("Foreign speed done: speed_ok=%d; Iran ping on top %d"
                   % (sum(1 for r in pool if r.speed_status == "ok"),
                      len(iran_top100)))
            continue
        # No speed-test cap: keep feeding speed-passing candidates
        # to the Iran probe stage until goal/budgets/deadline.
        if speed_phase_done and (stats["gp_rate_limited"]
                and stats["iran_rate_limited"]
                and (cho_fn is None or stats["cho_rate_limited"])):
            break
        # Skip configs whose speed is already known from a prior
        # stage/test; they were considered for probing above.
        while (speed_index < min(len(pool), SPEED_PHASE_MAX)
               and getattr(pool[speed_index], "speed_status", "")
               in ("ok", "failed")):
            speed_index += 1
        if speed_index >= min(len(pool), SPEED_PHASE_MAX):
            speed_phase_done = True
            run_deep_phase()
            iran_top100 = select_iran_top100()
            stats["iran_top100_selected"] = len(iran_top100)
            continue
        if not time_left():
            break
        batch = pool[speed_index:speed_index + batch_size]
        speed_index += len(batch)
        stats["batches"] += 1
        stats["speed_batches"] += 1
        speed_fn(batch, retry=False)
        for res in batch:
            if getattr(res, "speed_status", "unknown") == "unknown":
                res.speed_status = "failed"
        # One smaller retry for the most promising failures. This
        # rescues transient timeouts without retesting everything.
        failed = sorted(
            [r for r in batch if r.speed_status != "ok"],
            key=lambda r: (pattern_rank(r.config),
                           -candidate_score(r),
                           r.latency_ms if r.latency_ms >= 0 else 1e9))
        retry_batch = failed[:max(0, retry_cap - retries)]
        if retry_batch and time_left():
            retries += len(retry_batch)
            stats["speed_retried"] += len(retry_batch)
            speed_fn(retry_batch, retry=True)
            stats["speed_retry_ok"] += sum(
                1 for r in retry_batch if r.speed_status == "ok")
        refresh_qualified()
        log_fn(
            "Qualification speed batch %d: tested=%d speed_ok=%d "
            "qualified=%d/%d plain=%d/%d"
            % (stats["speed_batches"], speed_index,
               sum(1 for r in pool if r.speed_status == "ok"),
               stats["qualified"], target,
               stats["plain_qualified"], plain_target))

    refresh_qualified()
    tested = [r for r in pool
              if getattr(r, "speed_status", "") in ("ok", "failed")
              or r.iran_tested or r.gp_tested]
    stats["speed_tested"] = sum(
        1 for r in pool if r.speed_status in ("ok", "failed"))
    stats["speed_ok"] = sum(1 for r in pool if r.speed_status == "ok")
    stats["speed_failed"] = sum(
        1 for r in pool if r.speed_status == "failed")
    reasons = {}
    for res in pool:
        if is_strictly_qualified(res):
            reason = "qualified"
        elif res.speed_status == "failed":
            reason = "speed_failed"
        elif res.speed_status != "ok":
            reason = "not_speed_tested_budget"
        elif res.config.protocol in UDP_PROTOCOLS:
            reason = "udp_no_tcp_iran_probe"
        elif iran_status(res) == "fail" or globalping_status(res) == "fail":
            reason = "iran_unreachable"
        else:
            reason = "iran_unknown"
        reasons[reason] = reasons.get(reason, 0) + 1
    stats["exclusion_reasons"] = reasons
    stats["iran_probed"] = (stats["gp_checked"] + stats["iran_checked"]
                            + stats["cho_checked"])
    stats["speed_passed"] = stats["speed_ok"]
    _probed_keys = gp_tested | dc_tested | cho_tested
    stats["iran_top100_tested"] = sum(
        1 for r in iran_top100 if host_port_key(r) in _probed_keys
        or has_strong_iran_evidence(r))
    stats["iran_passed"] = sum(
        1 for r in iran_top100 if has_strong_iran_evidence(r))
    # Recompute deep counters at the end: attempts abandoned at
    # the deep-stage deadline may have completed (in background
    # workers) during later stages, and the funnel must reflect
    # the final state, not the mid-phase snapshot.
    stats.update(_deep_stats(pool))
    log_fn(
        "Qualification done: qualified=%d/%d plain=%d/%d "
        "pool=%d pool_plain=%d pool_sources=%d batches=%d "
        "speed_ok=%d speed_failed=%d iran_checked=%d "
        "gp_checked=%d reasons=%s"
        % (stats["qualified"], target, stats["plain_qualified"],
           plain_target, stats["pool"], stats["pool_plain"],
           stats["pool_sources"], stats["batches"],
           stats["speed_ok"], stats["speed_failed"],
           stats["iran_checked"], stats["gp_checked"], reasons))
    return tested, stats


def flag(cc):
    cc = (cc or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)


# Offline ISO 3166-1 alpha-2 -> Persian display names for countries
# commonly seen as proxy exits. Unknown valid codes fall back to the
# code itself; no network lookup is needed just to name a config.
COUNTRY_NAMES_FA = {
    "AD": "آندورا", "AE": "امارات", "AF": "افغانستان",
    "AL": "آلبانی", "AM": "ارمنستان", "AO": "آنگولا",
    "AR": "آرژانتین", "AT": "اتریش", "AU": "استرالیا",
    "AZ": "آذربایجان", "BA": "بوسنی و هرزگوین", "BD": "بنگلادش",
    "BE": "بلژیک", "BG": "بلغارستان", "BH": "بحرین",
    "BO": "بولیوی", "BR": "برزیل", "BY": "بلاروس",
    "CA": "کانادا", "CH": "سوئیس", "CL": "شیلی",
    "CN": "چین", "CO": "کلمبیا", "CR": "کاستاریکا",
    "CY": "قبرس", "CZ": "چک", "DE": "آلمان",
    "DK": "دانمارک", "DO": "جمهوری دومینیکن", "DZ": "الجزایر",
    "EC": "اکوادور", "EE": "استونی", "EG": "مصر",
    "ES": "اسپانیا", "FI": "فنلاند", "FR": "فرانسه",
    "GB": "بریتانیا", "GE": "گرجستان", "GH": "غنا",
    "GR": "یونان", "GT": "گواتمالا", "HK": "هنگ‌کنگ",
    "HN": "هندوراس", "HR": "کرواسی", "HU": "مجارستان",
    "ID": "اندونزی", "IE": "ایرلند", "IL": "اسرائیل",
    "IN": "هند", "IQ": "عراق", "IR": "ایران",
    "IS": "ایسلند", "IT": "ایتالیا", "JO": "اردن",
    "JP": "ژاپن", "KE": "کنیا", "KG": "قرقیزستان",
    "KH": "کامبوج", "KR": "کره جنوبی", "KW": "کویت",
    "KZ": "قزاقستان", "LB": "لبنان", "LK": "سری‌لانکا",
    "LT": "لیتوانی", "LU": "لوکزامبورگ", "LV": "لتونی",
    "MA": "مراکش", "MD": "مولداوی", "ME": "مونته‌نگرو",
    "MK": "مقدونیه شمالی", "MM": "میانمار", "MN": "مغولستان",
    "MT": "مالت", "MX": "مکزیک", "MY": "مالزی",
    "NG": "نیجریه", "NL": "هلند", "NO": "نروژ",
    "NP": "نپال", "NZ": "نیوزیلند", "OM": "عمان",
    "PA": "پاناما", "PE": "پرو", "PH": "فیلیپین",
    "PK": "پاکستان", "PL": "لهستان", "PR": "پورتوریکو",
    "PT": "پرتغال", "PY": "پاراگوئه", "QA": "قطر",
    "RO": "رومانی", "RS": "صربستان", "RU": "روسیه",
    "SA": "عربستان سعودی", "SE": "سوئد", "SG": "سنگاپور",
    "SI": "اسلوونی", "SK": "اسلواکی", "TH": "تایلند",
    "TJ": "تاجیکستان", "TM": "ترکمنستان", "TN": "تونس",
    "TR": "ترکیه", "TW": "تایوان", "UA": "اوکراین",
    "US": "آمریکا", "UY": "اروگوئه", "UZ": "ازبکستان",
    "VE": "ونزوئلا", "VN": "ویتنام", "ZA": "آفریقای جنوبی",
}


def country_display(cc, rank):
    """Return (code, Persian name, flag, unique display name).

    `cc` is the measured exit-IP country stored on Result.country.
    The rank is always included so several configs from one country
    remain distinct after import into a client.
    """
    code = (cc or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        code = ""
    country_name = COUNTRY_NAMES_FA.get(code, code or "کشور نامشخص")
    country_flag = flag(code)
    display_name = "%s %s %d" % (country_flag, country_name, int(rank))
    return code, country_name, country_flag, display_name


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
        if getattr(res, "is_new", False):
            marks += " 🆕 جدید"
        elif getattr(res, "state_improved", False):
            marks += " 🔼 بهتر شده"
        gp_status = globalping_status(res)
        if gp_status == "ok":
            marks += " 🏠🇮🇷✅ (%d/%d اینترنت خونگی)" % (
                res.gp_ok, res.gp_tested)
        elif gp_status == "fail":
            marks += " 🏠🇮🇷❌ (0/%d اینترنت خونگی)" % res.gp_tested
        status = iran_status(res)
        if status == "ok":
            marks += " 🇮🇷✅ (%d/%d نود ایران)" % (
                res.iran_ok, res.iran_tested)
        elif status == "fail":
            marks += " 🇮🇷❌ (0/%d نود ایران)" % res.iran_tested
        if res.latency_ms and res.latency_ms > SLOW_MS:
            marks += " 🐌"
        if is_cloudflare_fronted(res.config):
            marks += " ☁️WS"
        speed = (" — %s%.2f Mbps" % (
                     "≥" if speed_is_capped(res) else "",
                     effective_speed(res))
                 if effective_speed(res) >= 0 else
                 " — سرعت نامشخص")
        lines.append("%d. %s — %s %s — %.0fms%s%s%s" % (
            i, config_name(res), flag(res.country), res.country or "?",
            res.latency_ms if res.latency_ms >= 0 else -1, speed, tag, marks))
        lines.append(res.config.raw)
    if hidden:
        lines.append(hidden_text or (
            "… و %d تای دیگه (کندها، کلادفلر/WSها، اونایی که از "
            "ایران وصل نشدن و تکراری‌های هم‌ارائه‌دهنده از لیست "
            "برتر حذف شدن؛ همه توی فایل خروجی هستن)" % hidden))
    return lines


# ---------------------------------------------------------------------------
# Memory between scans (state.json committed back by the workflow)
# ---------------------------------------------------------------------------
# state.json maps sha256(raw config link) -> {first_seen, last_seen,
# best_latency_ms, speed_ok, iran_ok, gp_ok, sent_count} for configs
# in the latest top 10. It is diagnostic scan memory only; it never
# hides a current top-10 config from the Telegram button. Entries
# older than 7 days are pruned. Corrupt state is treated as empty.

def config_hash(res_or_raw):
    raw = getattr(getattr(res_or_raw, "config", None), "raw",
                  res_or_raw)
    return hashlib.sha256(
        str(raw or "").strip().encode("utf-8")).hexdigest()


def _safe_float(value, default=0.0):
    """Finite float or default. NaN/inf from a corrupt state or
    previous payload must not survive: inf last_seen never prunes,
    inf catalog totals crashed the anti-shrink gate's %d format,
    and NaN comparisons silently disarmed it."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _safe_int(value, default=0):
    return int(_safe_float(value, float(default)))


def load_state(path):
    """Persisted scan memory. Every section save_state writes must
    survive the round trip: geo_cache and shown_history used to be
    dropped here, so DNS geo was re-resolved and previous-run
    marking reset on every scan."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    def _dict(key):
        value = data.get(key)
        return value if isinstance(value, dict) else {}
    def _list(key):
        value = data.get(key)
        return value if isinstance(value, list) else []
    return {"version": 1, "configs": _dict("configs"),
            "source_stats": _dict("source_stats"),
            "source_health": _dict("source_health"),
            "pool": _list("pool"),
            "evidence_cache": _dict("evidence_cache"),
            "geo_cache": _dict("geo_cache"),
            "shown_history": _list("shown_history")}


def save_state(path, state):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def prune_state(state, now_ts, max_age_days=STATE_MAX_AGE_DAYS):
    cutoff = now_ts - max_age_days * 86400
    configs = state.get("configs", {})
    if not isinstance(configs, dict):
        configs = {}
    kept = {h: e for h, e in configs.items()
            if isinstance(e, dict)
            and _safe_float(e.get("last_seen")) >= cutoff}
    removed = len(configs) - len(kept)
    state["configs"] = kept
    return removed


def _status_flags(res):
    return {"clean": getattr(res, "speed_status", "") == "ok",
            "speed_ok": getattr(res, "speed_status", "") == "ok",
            "iran_ok": iran_status(res) == "ok",
            "gp_ok": globalping_status(res) == "ok"}


def annotate_state(clean, risky=None, state=None, now_ts=None):
    """Stamp is_new / state_improved on usable results and return
    stats. A config is new when its hash was never sent before;
    improved when it was sent before but is now clean or Iran/
    home-reachable and was not before. Prunes stale entries."""
    if state is None:
        raise TypeError("annotate_state requires state")
    now_ts = time.time() if now_ts is None else now_ts
    pruned = prune_state(state, now_ts)
    known = state.get("configs", {})
    if not isinstance(known, dict):
        known = {}
    stats = {"known": len(known), "new": 0, "improved": 0,
             "pruned": pruned}
    for res in list(clean) + list(risky or []):
        entry = known.get(config_hash(res))
        if not isinstance(entry, dict):
            entry = None
        res.is_new = entry is None
        res.state_improved = False
        if entry is None:
            stats["new"] += 1
        else:
            flags = _status_flags(res)
            res.state_improved = any(
                flags[k] and not entry.get(k)
                for k in ("speed_ok", "iran_ok", "gp_ok"))
            if res.state_improved:
                stats["improved"] += 1
    return stats


def annotate_source_success(results, state):
    """Source success learning: sources whose plain configs were
    shown/qualified in recent scans get a bounded ranking bonus
    (aggregate counts only, no hosts/credentials)."""
    stats = (state or {}).get("source_stats") or {}
    if not isinstance(stats, dict):
        stats = {}
    for res in results:
        entry = stats.get(source_id(res)) or {}
        if not isinstance(entry, dict):
            entry = {}
        # Corrupt state must never kill the scan (this runs
        # before qualification, outside any try in main()).
        shown_plain = max(0, _safe_int(entry.get("shown_plain")))
        res.source_success_bonus = min(20.0, shown_plain * 4.0)
    return stats


def update_state(state, shown, now_ts=None):
    """Record configs actually shown in the sent message."""
    now_ts = time.time() if now_ts is None else now_ts
    configs = state.setdefault("configs", {})
    if not isinstance(configs, dict):
        configs = state["configs"] = {}
    for res in shown:
        h = config_hash(res)
        entry = configs.get(h) or {}
        if not isinstance(entry, dict):
            entry = {}
        latency = _safe_float(getattr(res, "latency_ms", -1), -1.0)
        latency = latency if latency >= 0 else None
        best = entry.get("best_latency_ms")
        best = _safe_float(best, -1.0) if best is not None else None
        if best is not None and best < 0:
            best = None
        if latency is not None:
            best = latency if best is None else min(best, latency)
        entry.update(_status_flags(res))
        entry["first_seen"] = _safe_float(
            entry.get("first_seen")) or now_ts
        entry["last_seen"] = now_ts
        entry["best_latency_ms"] = best
        entry["sent_count"] = max(
            0, _safe_int(entry.get("sent_count"))) + 1
        configs[h] = entry
        history = state.setdefault("shown_history", [])
        if not isinstance(history, list):
            history = []
        history.append({"hash": server_credential_hash(res), "ts": now_ts})
        state["shown_history"] = history[-500:]
        # Aggregate source/pattern learning for next scans.
        source_stats = state.setdefault("source_stats", {})
        if not isinstance(source_stats, dict):
            source_stats = state["source_stats"] = {}
        sentry = source_stats.setdefault(source_id(res), {})
        if not isinstance(sentry, dict):
            sentry = source_stats[source_id(res)] = {}
        sentry["shown"] = max(0, _safe_int(sentry.get("shown"))) + 1
        if pattern_tier(res.config) < 2:
            sentry["shown_plain"] = (
                max(0, _safe_int(sentry.get("shown_plain"))) + 1)
        pattern = config_pattern_class(res.config)
        patterns = sentry.setdefault("patterns", {})
        if not isinstance(patterns, dict):
            patterns = sentry["patterns"] = {}
        patterns[pattern] = max(
            0, _safe_int(patterns.get(pattern))) + 1
        sentry["last_seen"] = now_ts
    prune_state(state, now_ts)
    return state


def prune_pool(state, now_ts=None):
    """Rolling qualified pool: drop entries older than TTL."""
    now_ts = time.time() if now_ts is None else now_ts
    cutoff = now_ts - POOL_TTL_HOURS * 3600
    pool = [e for e in (state.get("pool") or [])
            if isinstance(e, dict)
            and isinstance(e.get("raw"), str) and e["raw"].strip()
            and _safe_float(e.get("last_qualified")) >= cutoff]
    pool.sort(key=lambda e: -_safe_float(e.get("last_qualified")))
    for entry in pool:
        if "tier" in entry:
            entry["tier"] = _safe_int(entry.get("tier"), 4)
    state["pool"] = pool[:POOL_MAX]
    return state["pool"]


def pool_tagged_links(state, now_ts=None):
    """Pool configs as tagged source entries (priority -1) so they
    are TCP/tunnel retested every run before fresh candidates."""
    return [(e["raw"], "Pool", -1, "Pool:rolling")
            for e in prune_pool(state, now_ts)]


def stamp_pool_evidence(results, state, now_ts=None):
    """Stamp fresh (<EVIDENCE_CACHE_HOURS) Iran evidence from the
    rolling pool / host:port evidence cache onto usable results,
    so probe budget is spent on new candidates first."""
    now_ts = time.time() if now_ts is None else now_ts
    cutoff = now_ts - EVIDENCE_CACHE_HOURS * 3600
    by_hash = {config_hash(e["raw"]): e for e in prune_pool(state, now_ts)}
    cache = state.get("evidence_cache") or {}
    if not isinstance(cache, dict):
        cache = {}
    stamped = 0
    for res in results:
        entry = by_hash.get(config_hash(res))
        if entry:
            res.pool_member = True
            ev = entry.get("evidence") or {}
            if not isinstance(ev, dict):
                ev = {}
            if _safe_float(entry.get("last_qualified")) >= cutoff:
                if _safe_int(ev.get("gp_tested")) < 3:
                    ev = {**ev, "gp_ok": 0, "gp_tested": 0}
                for field in ("gp_ok", "gp_tested", "iran_ok",
                              "iran_tested", "tls_ok", "tls_tested",
                              "cho_ok", "cho_tested"):
                    setattr(res, field, max(0, _safe_int(ev.get(field))))
                # Previous speed/YouTube are NOT stamped as
                # current measurements: qualify skipped speed
                # tests for speed_status=ok, so a config that
                # collapsed since yesterday kept yesterday's
                # sustained/YouTube ranking all run. Keep them
                # only as prev_* hints; this run re-measures.
                speed = _safe_float(entry.get("speed_mbps"), -1.0)
                if entry.get("speed_mbps") is not None and speed >= 0:
                    res.prev_speed_mbps = speed
                sustained = _safe_float(
                    entry.get("sustained_mbps"), -1.0)
                if entry.get("sustained_mbps") is not None \
                        and sustained >= 0:
                    res.prev_sustained_mbps = sustained
                    res.prev_youtube_ok = bool(entry.get("youtube_ok"))
                stamped += 1
            continue
        cached = cache.get("%s:%d" % (core.norm_host(res.config.host),
                                      res.config.port))
        if isinstance(cached, dict) \
                and _safe_float(cached.get("ts")) >= cutoff:
            for field in ("gp_ok", "gp_tested", "iran_ok",
                          "iran_tested", "tls_ok", "tls_tested",
                          "cho_ok", "cho_tested"):
                setattr(res, field, max(0, _safe_int(cached.get(field))))
            stamped += 1
    return stamped


def update_pool(state, qualified, now_ts=None):
    """Merge this run's qualified configs into the rolling pool;
    expire stale, cap size keeping plain + recent first."""
    now_ts = time.time() if now_ts is None else now_ts
    by_hash = {config_hash(e["raw"]): e
               for e in prune_pool(state, now_ts)}
    for res in qualified:
        # Iran probing is disabled in the current pipeline, so
        # requiring strict Iran qualification meant the rolling
        # pool never refreshed. Keep alive, non-weak, measured
        # configs (plain first via tier sort below).
        if not getattr(res, "tunnel_ok", False):
            continue
        if not (is_strictly_qualified(res)
                or (not is_proven_weak(res)
                    and effective_speed(res) >= FLOOR_SPEED_MBPS)):
            continue
        h = config_hash(res)
        entry = by_hash.get(h) or {"raw": res.config.raw,
                                   "first_qualified": now_ts}
        entry.update({
            "last_qualified": now_ts,
            "country": (res.country or "").upper(),
            "exit_ip": res.exit_ip or "",
            "is_fresh": not bool(getattr(res, "is_previous", False)),
            "is_previous": bool(getattr(res, "is_previous", False)),
            "strong_evidence": has_top10_evidence(res),
            "source": source_label(res),
            "pattern": config_pattern_class(res.config),
            "tier": pattern_tier(res.config),
            "speed_mbps": _reported_mbps(
                getattr(res, "speed_mbps", -1)),
            "sustained_mbps": _reported_mbps(
                getattr(res, "sustained_mbps", -1)),
            "youtube_ok": bool(getattr(res, "youtube_ok", False)),
            "https_ok": bool(getattr(res, "https_ok", False)),
            "evidence": {f: max(0, _safe_int(getattr(res, f, 0)))
                         for f in
                         ("gp_ok", "gp_tested", "iran_ok",
                          "iran_tested", "tls_ok", "tls_tested",
                          "cho_ok", "cho_tested")},
        })
        by_hash[h] = entry
    pool = sorted(by_hash.values(),
                  key=lambda e: (_safe_int(e.get("tier"), 4),
                                 -_safe_float(e.get("sustained_mbps")
                                              or e.get("speed_mbps")),
                                 -_safe_float(e.get("last_qualified"))))
    state["pool"] = pool[:POOL_MAX]
    return state["pool"]


def update_evidence_cache(state, results, now_ts=None):
    now_ts = time.time() if now_ts is None else now_ts
    cutoff = now_ts - EVIDENCE_CACHE_HOURS * 3600
    raw_cache = state.get("evidence_cache") or {}
    if not isinstance(raw_cache, dict):
        raw_cache = {}
    cache = {k: v for k, v in raw_cache.items()
             if isinstance(v, dict)
             and _safe_float(v.get("ts")) >= cutoff}
    for res in results:
        if not (getattr(res, "gp_tested", 0) or getattr(res, "iran_tested", 0)
                or getattr(res, "cho_tested", 0)):
            continue
        cache["%s:%d" % (core.norm_host(res.config.host), res.config.port)] = {
            "ts": now_ts,
            **{f: max(0, _safe_int(getattr(res, f, 0))) for f in
               ("gp_ok", "gp_tested", "iran_ok", "iran_tested",
                "tls_ok", "tls_tested", "cho_ok", "cho_tested")}}
    # Cap by recency, not insertion order: state.json is saved
    # with sort_keys, so [-2000:] kept alphabetically-last hosts
    # and evicted just-refreshed entries.
    freshest = sorted(cache.items(),
                      key=lambda kv: -_safe_float(kv[1].get("ts")))
    state["evidence_cache"] = dict(freshest[:2000])
    return state["evidence_cache"]


def _diverse_take(ordered, limit, max_per_asn=2, max_per_net24=2,
                  weak_limit=None):
    """Take up to `limit` in ranked order, deduped by credential,
    server host:port and exit IP, capped per ASN+country and
    exit /24. Backfill passes relax caps (never credential
    dedupe) so diversity does not cost quantity. When
    `weak_limit` is set, proven-weak configs may only fill
    beyond that many slots (weak filtered when alternatives
    exist, still shown when they are all there is)."""
    out, seen = [], set()
    seen_host_port, seen_exit = set(), set()
    per_asn, per_net = {}, {}
    hashes = {id(r): server_credential_hash(r) for r in ordered}
    non_weak_hashes = {hashes[id(r)] for r in ordered
                       if not is_proven_weak(r)}

    def try_take(res, relaxed):
        if len(out) >= limit:
            return
        key = hashes[id(res)]
        if key in seen:
            return
        if (weak_limit is not None and is_proven_weak(res)
                and len(out) < weak_limit
                and not non_weak_hashes.issubset(seen)):
            return
        if not relaxed:
            if host_port_key(res) in seen_host_port:
                return
            if res.exit_ip and res.exit_ip in seen_exit:
                return
            asn = asn_key(res)
            if asn[0] in ("asn", "org") and per_asn.get(
                    asn, 0) >= max_per_asn:
                return
            net = _exit_net24(res)
            if net and per_net.get(net, 0) >= max_per_net24:
                return
        seen.add(key)
        seen_host_port.add(host_port_key(res))
        if res.exit_ip:
            seen_exit.add(res.exit_ip)
        asn = asn_key(res)
        per_asn[asn] = per_asn.get(asn, 0) + 1
        net = _exit_net24(res)
        if net:
            per_net[net] = per_net.get(net, 0) + 1
        out.append(res)

    for res in ordered:
        try_take(res, relaxed=False)
    if len(out) < limit:
        for res in ordered:
            try_take(res, relaxed=True)
    return out


def select_alive_top(items, limit=TOP_N):
    """Best alive configs (no Iran probing): recommendation tier
    (decent plain TCP+TLS first, proven-weak last), then quality
    score (sustained throughput, YouTube/HTTPS, real delay;
    Telegram/freshness only as tiebreaks, shared-server
    penalty). Deduped by server/exit, capped per ASN and /24,
    proven-weak (<2Mbps) only fills when alternatives run out."""
    alive = annotate_shared_penalty(
        [r for r in items if getattr(r, "tunnel_ok", False)])
    alive.sort(key=recommended_key)
    non_weak = sum(1 for r in alive if not is_proven_weak(r))
    out = _diverse_take(alive, limit,
                        weak_limit=min(limit, non_weak))
    # Backfill may have appended a relaxed duplicate-server copy
    # ahead of a better distinct one in ranked order; restore
    # ranked order for display.
    rank = {id(r): i for i, r in enumerate(alive)}
    out.sort(key=lambda r: rank[id(r)])
    return out, max(0, len(alive) - len(out)), "alive", len(alive)


def select_alive_pool(items, limit=200):
    """Alive pool for the bot/self-test (subs/alive order).

    Same ranking as the top 10, deduped by server/exit with
    looser ASN//24 caps, proven-weak excluded entirely when at
    least `limit` non-weak distinct servers exist, else weak
    configs tail the pool instead of heading it (the old sort
    put unmeasured/weak plain ahead of proven-strong configs
    for the full 200)."""
    alive = annotate_shared_penalty(
        [r for r in items if getattr(r, "tunnel_ok", False)])
    alive.sort(key=recommended_key)
    non_weak = [r for r in alive if not is_proven_weak(r)]
    pool_items = non_weak if len(non_weak) >= limit else alive
    out = _diverse_take(pool_items, limit, max_per_asn=10,
                        max_per_net24=6,
                        weak_limit=min(limit, len(non_weak)))
    rank = {id(r): i for i, r in enumerate(alive)}
    out.sort(key=lambda r: rank[id(r)])
    return out


def select_message_configs(clean, risky=None, use_state=False):
    """Select the durable top 10.

    `use_state` is accepted for compatibility but no longer hides
    configs: the button must always be able to return the current
    best 10, even if some were present in the previous hour.
    """
    usable = list(clean) + list(risky or [])
    top10, hidden, mode, qualified_count = select_alive_top(
        usable, limit=TOP_N)
    return {"selection_mode": mode,
            "qualified_count": qualified_count,
            "iran_items": usable, "iran_shown": top10,
            "iran_hidden": hidden,
            "clean_rest": [], "clean_shown": [],
            "clean_hidden": 0,
            "risky_rest": [], "risky_shown": [],
            "risky_hidden": 0,
            "top_overall": top10, "top10": top10,
            "shown": top10, "nothing_new": False}

def fetch_worker_proxy_count(opener=None):
    """Best-effort proxy count from the Worker's public status.

    The tested proxy list lives in the Worker Durable Object, not
    in the scan; /status.json exposes only the aggregate count.
    Returns None on any failure (message then omits the line
    rather than printing a wrong zero)."""
    base = os.environ.get("WORKER_URL", "").strip() or \
        "https://iran-config-scanner-bot.annalisa81h.workers.dev"
    try:
        import urllib.request
        req = urllib.request.Request(
            base.rstrip("/") + "/status.json",
            headers={"user-agent": "iran-config-scanner"})
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=10) as res:
            data = json.loads(res.read().decode("utf-8", "replace"))
        count = data.get("proxy_count")
        return int(count) if count is not None else None
    except Exception:
        return None


def build_telegram_message(funnel, clean, risky=None, when="",
                           warp=None, use_state=False):
    """Concise scan notification (میلاد, 2026-12-29): total
    configs, count after dedupe, proxy count. Nothing else."""
    f = funnel or {}
    def n(key, fallback=0):
        try:
            return int(f.get(key, fallback) or 0)
        except Exception:
            return fallback
    if not f:
        return "✅ اسکن انجام شد\nهمه کانفیگ‌ها: %d\n" % len(clean or [])
    lines = ["✅ اسکن انجام شد",
             "همه کانفیگ‌ها: %d" % n("raw_fetched",
                                     n("raw_fetched_sources")),
             "بعد حذف تکراری: %d" % n("deduped_count",
                                       n("after_dedup"))]
    if f.get("proxy_count") is not None:
        lines.append("پروکسی‌ها: %d" % n("proxy_count"))
    return "\n".join(lines) + "\n"

def iran_status_label(res):
    """Human/machine label combining home and datacenter probes."""
    gp = globalping_status(res)
    dc = iran_status(res)
    if gp == "ok":
        return ("iran_probe_ok"
                if getattr(res, "gp_network", "eyeball") == "iran_any"
                else "iran_home_ok")
    if (getattr(res, "cho_ok", 0) or 0) > 0 and gp != "fail":
        return "iran_probe_ok"
    if dc == "ok" and gp == "unknown":
        return "iran_datacenter_ok"
    if gp == "fail" and dc == "fail":
        return "iran_fail"
    if gp == "fail" or dc == "fail":
        return "iran_partial_fail"
    return "unknown"


def config_id(raw):
    """Short stable id for bot callbacks/self-test (hash only)."""
    return hashlib.sha256(str(raw or "").encode()).hexdigest()[:16]


def _payload_items(results, limit=TOP_N):
    items = []
    for rank, res in enumerate(list(results)[:limit], 1):
        # Result.country is measured from the tunnel exit IP. There
        # is no separate server-IP country field in the current
        # pipeline, so unknown exit country stays honestly unknown.
        country_code, country_name, country_flag, display_name = \
            country_display(res.country, rank)
        items.append({
            "rank": rank,
            "id": config_id(res.config.raw),
            "name": display_name,
            "display_name": display_name,
            "original_name": config_name(res),
            "config": core.rename_config_link(
                res.config.raw, display_name),
            "protocol": res.config.protocol,
            "host": res.config.host,
            "port": res.config.port,
            "exit_ip": res.exit_ip or "",
            "exit_country": country_code,
            "country_code": country_code,
            "country_name_fa": country_name,
            "country_flag": country_flag,
            "country_source": "exit_ip" if country_code else "unknown",
            "iran_status": "alive",
            "iran_home_ok": int(getattr(res, "gp_ok", 0) or 0),
            "iran_home_tested": int(getattr(res, "gp_tested", 0) or 0),
            "iran_datacenter_ok": int(getattr(res, "iran_ok", 0) or 0),
            "iran_datacenter_tested": int(
                getattr(res, "iran_tested", 0) or 0),
            "iran_checkhost_one_ok": int(
                getattr(res, "cho_ok", 0) or 0),
            "iran_checkhost_one_tested": int(
                getattr(res, "cho_tested", 0) or 0),
            "iran_tls_ok": int(getattr(res, "tls_ok", 0) or 0),
            "iran_tls_tested": int(getattr(res, "tls_tested", 0) or 0),
            "transport": config_transport(res.config),
            "security": config_security(res.config),
            "pattern": config_pattern_class(res.config),
            "latency_ms": (round(float(res.latency_ms), 1)
                           if res.latency_ms >= 0 else None),
            "speed_mbps": _reported_mbps(
                getattr(res, "speed_mbps", -1)),
            "speed_capped": bool(
                getattr(res, "speed_capped", False)
                or core.clamp_reported_mbps(
                    getattr(res, "speed_mbps", -1))[1]),
            "speed_bytes": int(getattr(res, "speed_bytes", 0) or 0),
            "speed_seconds": (round(float(res.speed_seconds), 3)
                              if getattr(res, "speed_seconds", 0)
                              else None),
            "speed_status": getattr(res, "speed_status", "unknown"),
            "sustained_mbps": _reported_mbps(
                getattr(res, "sustained_mbps", -1)),
            "sustained_capped": bool(
                getattr(res, "sustained_capped", False)
                or core.clamp_reported_mbps(
                    getattr(res, "sustained_mbps", -1))[1]),
            "youtube_ok": bool(getattr(res, "youtube_ok", False)),
            "https_ok": bool(getattr(res, "https_ok", False)),
            "usability_status": getattr(
                res, "usability_status", "unknown"),
            "quality_band": quality_band(res),
            "quality_score": round(quality_score(res), 2),
            "recommendation_tier": recommendation_tier(res),
            "delay_ms": (round(real_delay_ms(res), 1)
                         if real_delay_ms(res) >= 0 else None),
            "youtube_ms": (round(float(res.youtube_ms), 1)
                           if getattr(res, "youtube_ms", -1) >= 0
                           else None),
            "https_ms": (round(float(res.https_ms), 1)
                         if getattr(res, "https_ms", -1) >= 0
                         else None),
            "shared_penalty": round(
                float(getattr(res, "shared_penalty", 0) or 0), 2),
            "alive": bool(getattr(res, "tunnel_ok", False)),
            # Worker labels قبلی/تکراری from this; it was never
            # in the payload, so the label/rank never fired.
            "is_previous": bool(getattr(res, "is_previous", False)),
            "qualified": bool(getattr(res, "tunnel_ok", False)),
            "iran_qualified": False,
            "fallback": False,
            "source": source_label(res),
            "source_id": source_id(res),
        })
    return items



def _speed_pool_rank(res):
    """Speed-pool order: recommendation tier, Iran-qualified
    within the tier, then quality score (sustained throughput,
    YouTube/HTTPS, real delay; Telegram only a tiebreak inside
    quality_score, no longer ahead of a 10x faster config)."""
    return (recommendation_tier(res),
            0 if is_strictly_qualified(res) else 1,
            -quality_score(res),
            real_delay_ms(res) if real_delay_ms(res) >= 0 else 1e9,
            -effective_speed(res))


def select_speed_pool(results, limit=SPEED_POOL_MAX):
    """Up to `limit` speed-passed (or Iran-qualified) configs;
    the first 50 are the delivered «۵۰ کانفیگ» list.

    Proven-weak (<2Mbps / failed deep) configs are excluded
    when at least `limit` non-weak alternatives exist, and can
    never enter the first 50 while 50 non-weak exist.
    Telegram-channel configs reserve up to 40% of slots, but
    only non-weak ones and only from the ranked head, so the
    quota cannot pull a 1Mbps channel config past fast plain
    alternatives. Deduped by server host:port and exit IP;
    first 50 capped per pattern class and per ASN."""
    candidates = annotate_shared_penalty(
        [r for r in results
         if getattr(r, "tunnel_ok", False)
         and (getattr(r, "speed_status", "") == "ok"
              or is_strictly_qualified(r))])
    non_weak = [r for r in candidates if not is_proven_weak(r)]
    if len(non_weak) >= limit:
        candidates = non_weak
    ranked = sorted(candidates, key=_speed_pool_rank)
    selected, seen, seen_exit = [], set(), set()

    def take(res):
        key = config_id(res.config.raw)
        hp = host_port_key(res)
        if key in seen or hp in seen:
            return False
        if res.exit_ip and res.exit_ip in seen_exit \
                and len(selected) < TOP50_N:
            return False
        seen.add(key); seen.add(hp)
        if res.exit_ip:
            seen_exit.add(res.exit_ip)
        selected.append(res)
        return True

    # Telegram reserve: non-weak channel configs from the top
    # 3x-limit ranked head only, at most 20 of the first 50 so
    # the quota cannot bypass the pattern/ASN caps below; the
    # rest of the 40% quota fills after the first 50.
    tg_quota = int(limit * 0.4)
    first50 = min(limit, TOP50_N)

    def take_tg(quota):
        for res in ranked[:max(limit * 3, TOP50_N)]:
            if len(selected) >= quota:
                break
            if source_label(res).startswith("TG:") \
                    and not is_proven_weak(res):
                take(res)

    take_tg(min(tg_quota, 20, first50))
    # First 50 (the delivered list) must not be one pattern or
    # one ASN, and must not contain proven-weak configs while
    # non-weak alternatives exist.
    pattern_counts, asn_counts = {}, {}
    for res in list(selected):
        pc = config_pattern_class(res.config)
        pattern_counts[pc] = pattern_counts.get(pc, 0) + 1
        asn_counts[asn_key(res)] = asn_counts.get(asn_key(res), 0) + 1
    for res in ranked:
        if len(selected) >= first50:
            break
        if is_proven_weak(res) and len(non_weak) >= first50:
            continue
        pc = config_pattern_class(res.config)
        if pattern_counts.get(pc, 0) >= 20:
            continue
        asn = asn_key(res)
        if asn[0] in ("asn", "org") and asn_counts.get(asn, 0) >= 5:
            continue
        if take(res):
            pattern_counts[pc] = pattern_counts.get(pc, 0) + 1
            asn_counts[asn] = asn_counts.get(asn, 0) + 1
    take_tg(tg_quota)
    for res in ranked:
        if len(selected) >= limit:
            break
        take(res)
    # Relax exit-IP dedupe only to reach the limit.
    if len(selected) < limit:
        for res in ranked:
            if len(selected) >= limit:
                break
            key = config_id(res.config.raw)
            if key in seen or host_port_key(res) in seen:
                continue
            seen.add(key); seen.add(host_port_key(res))
            selected.append(res)
    return sorted(selected, key=_speed_pool_rank)


def build_latest_speed_pool_payload(results, generated_at=None,
                                    funnel=None):
    if generated_at is None:
        generated_at = datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds")
    pool = select_speed_pool(results)
    items = _payload_items(pool, limit=SPEED_POOL_MAX)
    return {
        "version": 1,
        "generated_at": generated_at,
        "scan_version": SCAN_VERSION,
        "criteria": "speed_passed_plain_first_telegram_priority",
        "count": len(items),
        "qualified_count": sum(1 for i in items if i["alive"]),
        "telegram_count": sum(
            1 for i in items if str(i.get("source", "")).startswith("TG:")),
        "items": items,
        "funnel": dict(funnel or {}),
    }


def build_latest_top10_payload(top10, generated_at=None, funnel=None,
                               selection_mode=None):
    """Durable data consumed by the Telegram webhook button."""
    if generated_at is None:
        generated_at = datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds")
    items = _payload_items(top10)
    if selection_mode is None:
        selection_mode = (
            "qualified" if items and all(i["qualified"] for i in items)
            else "fallback_unknown" if items else "empty")
    return {
        "version": 2,
        "generated_at": generated_at,
        "scan_version": SCAN_VERSION,
        "criteria": "plain_first_tier2_fill_rolling_pool_iran_strong",
        "selection_mode": selection_mode,
        "count": len(items),
        "items": items,
        "funnel": dict(funnel or {}),
    }


def select_by_country(items, limit=None):
    """{code: [alive results]} by exit-IP country, ranked by
    recommendation tier/quality, deduped by server host:port
    (not only credential: ten credentials on one server used
    to fill a country's list) and exit IP within the country."""
    alive = annotate_shared_penalty(
        [r for r in items if getattr(r, "tunnel_ok", False)])
    alive.sort(key=recommended_key)
    out, seen, seen_exit = {}, set(), set()
    for r in alive:
        key = host_port_key(r)
        if key in seen:
            continue
        code = _norm_country_code(r.country) or "??"
        exit_key = (code, r.exit_ip)
        if r.exit_ip and exit_key in seen_exit:
            continue
        seen.add(key)
        if r.exit_ip:
            seen_exit.add(exit_key)
        out.setdefault(code, []).append(r)
    if limit:
        out = {k: v[:limit] for k, v in out.items()}
    return out


def build_latest_by_country_payload(items, generated_at=None,
                                    funnel=None):
    if generated_at is None:
        generated_at = datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds")
    by_country = select_by_country(items)
    countries = {}
    for code in sorted(by_country,
                       key=lambda c: (-len(by_country[c]), c)):
        _cc, name_fa, country_flag, _dn = country_display(code, 1)
        country_items = _payload_items(by_country[code],
                                       limit=len(by_country[code]))
        countries[code] = {
            "code": code, "name_fa": name_fa, "flag": country_flag,
            "count": len(country_items), "items": country_items,
        }
    return {
        "version": 1,
        "generated_at": generated_at,
        "scan_version": SCAN_VERSION,
        "criteria": "plain_first_tier2_fill_rolling_pool_iran_strong",
        "country_source": "exit_ip",
        "counts": {code: countries[code]["count"]
                   for code in countries},
        "countries": countries,
        "funnel": dict(funnel or {}),
    }


# ---------------------------------------------------------------------------
# Full catalog: ALL deduped configs by country + type (میلاد 2026-12-26:
# categorized counts were too low; he wants every config, separated by
# country). Tunnel-tested alive configs use their measured exit country;
# the rest use server-IP allocation country from the five RIR delegated
# stats files (free, no API limits), resolving domain hosts in parallel.
# Alive-tested entries sort first and are flagged; the rest are honestly
# marked untested. Storage is compact (joined links + flag/type strings)
# inside latest_by_country.json, which the deployed workflow commits.
# ---------------------------------------------------------------------------

CATALOG_TYPE_KEYS = ("plain", "reality", "ws", "grpc", "xhttp",
                     "trojan", "vmess", "ss", "hysteria2", "other")
RIR_DELEGATED_URLS = (
    "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest",
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest",
    "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest",
)


def config_type_key(cfg):
    """Bot type bucket, mirroring worker.js configType()."""
    proto = (cfg.protocol or "").lower()
    transport = config_transport(cfg)
    security = config_security(cfg)
    pattern = config_pattern_class(cfg)
    if proto in ("hysteria2", "hy2"):
        return "hysteria2"
    if proto == "ss":
        return "ss"
    if transport == "grpc":
        return "grpc"
    if transport in ("xhttp", "httpupgrade"):
        return "xhttp"
    if transport == "ws":
        return "ws"
    if security == "reality" or pattern.startswith("reality"):
        return "reality"
    if pattern.startswith("plain_"):
        return "plain"
    if proto == "trojan":
        return "trojan"
    if proto == "vmess":
        return "vmess"
    if transport == "tcp" and security == "tls":
        return "plain"
    return "other"


def _norm_country_code(value):
    """ISO alpha-2 or "" (UK, the reserved alias some geo sources
    emit, maps to GB so it lands in the GB bucket)."""
    code = str(value or "").strip().upper()
    if code == "UK":
        code = "GB"
    if len(code) != 2 or not code.isalpha() or code == "ZZ":
        return ""
    return code


def parse_rir_delegated(text):
    """[(start_int, end_int, cc, version)] from delegated stats text."""
    ranges = []
    for line in (text or "").splitlines():
        parts = line.split("|")
        if len(parts) < 7 or parts[2] not in ("ipv4", "ipv6"):
            continue
        # available/reserved blocks are not allocated to the cc.
        if parts[6].strip().lower() in ("available", "reserved"):
            continue
        cc = _norm_country_code(parts[1])
        if not cc:
            continue
        try:
            addr = ipaddress.ip_address(parts[3].strip())
            start = int(addr)
            value = int(parts[4])
        except ValueError:
            continue
        if parts[2] == "ipv4":
            if addr.version != 4 or not 1 <= value <= (1 << 32) \
                    or start + value > (1 << 32):
                continue
            ranges.append((start, start + value - 1, cc, 4))
        else:
            # value is a prefix length; an out-of-range one used
            # to build a gigantic end integer (1 << huge).
            if addr.version != 6 or not 0 <= value <= 128:
                continue
            end = start + (1 << (128 - value)) - 1
            if end >= (1 << 128):
                continue
            ranges.append((start, end, cc, 6))
    return ranges


class IpCountryIndex:
    """Bisect lookup over RIR allocation ranges."""

    def __init__(self, ranges):
        self._lookup_cache = {}
        self.by_version = {}
        for version in (4, 6):
            rows = sorted(r for r in ranges if r[3] == version)
            # Prefix max of range ends: scanning back from the
            # bisect point can stop as soon as no earlier range
            # can still contain the address. (A fixed 64-entry
            # window missed a wide allocation containing >64
            # narrower ones that started before the address.)
            prefix_max_end = []
            widest = -1
            for _s, end, _cc, _v in rows:
                widest = max(widest, end)
                prefix_max_end.append(widest)
            self.by_version[version] = (
                [r[0] for r in rows], rows, prefix_max_end)

    def lookup(self, ip_text):
        # Thousands of configs share host IPs; the backward scan
        # over nested allocations is the expensive part, so cache
        # per address (bounded: one entry per distinct host IP).
        key = str(ip_text).strip()
        if key in self._lookup_cache:
            return self._lookup_cache[key]
        try:
            addr = ipaddress.ip_address(key)
        except ValueError:
            return ""
        starts, rows, prefix_max_end = self.by_version.get(
            addr.version, ([], [], []))
        value = int(addr)
        idx = bisect.bisect_right(starts, value) - 1
        best = ""
        best_span = None
        j = idx
        while j >= 0 and prefix_max_end[j] >= value:
            start, end, cc, _v = rows[j]
            if start <= value <= end:
                span = end - start
                if best_span is None or span < best_span:
                    best, best_span = cc, span
            j -= 1
        if len(self._lookup_cache) < 200000:
            self._lookup_cache[key] = best
        return best


def fetch_ip_country_index(opener=None, timeout=20, deadline=None):
    opener = opener or urllib.request.urlopen
    if deadline is not None:
        # The geo stage deadline must bound this fetch too: it
        # used to run a flat 20s-per-file (per-recv, unbounded
        # body) before the DNS deadline was even consulted,
        # eating the TCP stage's absolute deadline.
        timeout = min(timeout, deadline - time.time())
        if timeout <= 0:
            return IpCountryIndex([]), 0

    def grab(url):
        try:
            with opener(url, timeout=timeout) as resp:
                return resp.read(64 * 1024 * 1024).decode(
                    "utf-8", "replace")
        except Exception:
            return ""

    ranges = []
    pool = ThreadPoolExecutor(max_workers=5)
    try:
        futures = [pool.submit(grab, url) for url in RIR_DELEGATED_URLS]
        wait = None
        if deadline is not None:
            wait = max(0.0, deadline - time.time())
        try:
            for fut in as_completed(futures, timeout=wait):
                try:
                    ranges.extend(parse_rir_delegated(fut.result()))
                except Exception:
                    pass
        except Exception:
            pass  # partial RIR data beats missing the deadline
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return IpCountryIndex(ranges), len(ranges)


def classify_config_countries(configs, state=None, deadline=None,
                              index=None, resolver=None, log_fn=None):
    """{id(cfg): cc} for every config via server host geo.

    IP hosts: RIR allocation lookup. Domain hosts: parallel DNS
    (cached in state geo_cache across runs), then lookup. Unknown
    stays "" (-> "??" bucket), never guessed.
    """
    log_fn = log_fn or log
    if index is None:
        index, range_count = fetch_ip_country_index(deadline=deadline)
        log_fn("Geo: %d RIR allocation ranges loaded" % range_count)
    cache = {}
    if isinstance(state, dict) \
            and isinstance(state.get("geo_cache"), dict):
        cache = {str(k).lower(): _norm_country_code(v)
                 for k, v in state["geo_cache"].items()
                 if _norm_country_code(v)}
    result = {}
    domains = {}
    used_cache = set()
    for cfg in configs:
        host = _domain_of(cfg.host)
        if not host:
            result[id(cfg)] = ""
        elif _is_ip(host):
            result[id(cfg)] = index.lookup(host)
        elif host in cache:
            result[id(cfg)] = cache[host]
            used_cache.add(host)
        else:
            domains.setdefault(host, []).append(cfg)

    def resolve(host):
        try:
            infos = (resolver or socket.getaddrinfo)(
                host, None, proto=socket.IPPROTO_TCP)
            for info in infos or []:
                ip = info[4][0]
                cc = index.lookup(ip)
                if cc:
                    return host, cc
        except Exception:
            pass
        return host, ""

    resolved = 0
    if domains and (deadline is None or time.time() < deadline):
        timeout = None
        if deadline is not None:
            timeout = max(0.0, deadline - time.time())
        pool = ThreadPoolExecutor(max_workers=200)
        try:
            # as_completed, not pool.map: map yields in submission
            # order, so one slow domain at the front blocked every
            # completed resolution behind it and the deadline
            # discarded all of them (and their cache entries).
            futures = {pool.submit(resolve, host): host
                       for host in domains}
            try:
                for fut in as_completed(futures, timeout=timeout):
                    try:
                        host, cc = fut.result()
                    except Exception:
                        continue
                    if cc:
                        cache[host] = cc
                        used_cache.add(host)
                        resolved += 1
                    for cfg in domains[host]:
                        result[id(cfg)] = cc
            except Exception:
                pass  # deadline: keep whatever completed
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
    for host, cfgs in domains.items():
        for cfg in cfgs:
            result.setdefault(id(cfg), cache.get(host, ""))
    if isinstance(state, dict):
        # Keep entries used/resolved this run first: state.json
        # is saved sort_keys, so [-30000:] evicted alphabetically
        # -first domains even when they were just used, while
        # keeping never-used ones.
        kept = {h: cache[h] for h in used_cache if h in cache}
        for host, cc in cache.items():
            if len(kept) >= 30000:
                break
            kept.setdefault(host, cc)
        state["geo_cache"] = kept
    known = sum(1 for v in result.values() if v)
    log_fn("Geo: country for %d/%d configs (%d domains resolved, "
           "%d cached)" % (known, len(configs), resolved, len(cache)))
    return result


def build_all_catalog_payload(configs, results_by_cfg_id, geo_map,
                              generated_at=None, funnel=None):
    """Compact full catalog grouped by country.

    Per country: links joined by newline (alive-tested first,
    ranked by recommendation tier/quality within alive),
    flags[i]: '2' tunnel-alive, '1' TCP-alive only, '0' untested/
    dead; types[i]: index into CATALOG_TYPE_KEYS; qualities[i]:
    quality_band digit for alive rows, '9' otherwise (embedded
    slice + subs ordering use it so proven-weak alive configs
    do not head a country/type sub). Exit country wins for
    tunnel-tested configs; server geo otherwise.
    """
    if generated_at is None:
        generated_at = datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds")
    groups = {}
    type_counts = {}
    alive_total = 0
    annotate_shared_penalty(
        [r for r in (results_by_cfg_id or {}).values()
         if r is not None and getattr(r, "tunnel_ok", False)])
    for cfg in configs:
        res = results_by_cfg_id.get(id(cfg))
        alive = bool(res is not None and getattr(res, "tunnel_ok", False))
        tcp_ok = bool(res is not None and getattr(res, "tcp_ok", False))
        exit_code = _norm_country_code(
            getattr(res, "country", "")) if alive else ""
        if exit_code:
            code = exit_code
            source = "exit"
        else:
            code = _norm_country_code(geo_map.get(id(cfg))) or "??"
            source = "server" if code != "??" else "unknown"
        flag_digit = "2" if alive else "1" if tcp_ok else "0"
        type_key = config_type_key(cfg)
        type_counts[type_key] = type_counts.get(type_key, 0) + 1
        alive_total += 1 if alive else 0
        # Alive rows rank exactly like the shown lists
        # (recommendation tier + quality score); TCP/untested
        # rows keep pattern/source order below them.
        if alive:
            sort_key = (0,) + recommended_key(res)
        elif tcp_ok:
            sort_key = (1, pattern_rank(cfg),
                        getattr(cfg, "source_priority", 5), 0, 0, 0)
        else:
            sort_key = (2, pattern_rank(cfg),
                        getattr(cfg, "source_priority", 5), 0, 0, 0)
        groups.setdefault(code, []).append((
            sort_key, cfg, flag_digit, type_key, source,
            str(quality_band(res)) if alive else "9"))
    countries = {}
    for code in sorted(groups, key=lambda c: (-len(groups[c]), c)):
        rows = sorted(groups[code], key=lambda r: r[0])
        _cc, name_fa, country_flag, _dn = country_display(
            code if code != "??" else "", 1)
        links, flags, types, qualities = [], [], [], []
        for rank, (_k, cfg, flag_digit, type_key, _src,
                   quality) in enumerate(rows, 1):
            label = "%s %s %d%s" % (
                country_flag, name_fa, rank,
                " ✅" if flag_digit == "2" else "")
            links.append(core.rename_config_link(cfg.raw, label))
            flags.append(flag_digit)
            types.append(str(CATALOG_TYPE_KEYS.index(type_key)))
            qualities.append(quality)
        countries[code] = {
            "code": code, "name_fa": name_fa, "flag": country_flag,
            "count": len(rows),
            "alive_count": sum(1 for r in rows if r[2] == "2"),
            "tcp_count": sum(1 for r in rows if r[2] == "1"),
            "links": "\n".join(links),
            "flags": "".join(flags),
            "types": "".join(types),
            "qualities": "".join(qualities),
        }
    total = sum(c["count"] for c in countries.values())
    return {
        "version": 2,
        "generated_at": generated_at,
        "scan_version": SCAN_VERSION,
        "criteria": "all_deduped_by_country_alive_first",
        "country_source": "exit_ip_for_alive_server_geo_otherwise",
        "total": total,
        "alive_total": alive_total,
        "type_keys": list(CATALOG_TYPE_KEYS),
        "type_counts": type_counts,
        "counts": {code: c["count"] for code, c in countries.items()},
        "alive_counts": {code: c["alive_count"]
                         for code, c in countries.items()},
        "countries": countries,
        "funnel": dict(funnel or {}),
    }


def format_latest_top10_text(payload):
    lines = [
        "۱۰ کانفیگ برتر — %s" % payload.get("generated_at", ""),
        "معیار: زنده تست‌شده و ساده‌ها اول؛ پینگ/سرعت دانلود از اسکنره، نه اینترنت تو",
        ("⚠️ هیچ کانفیگ کاملاً تأییدشده‌ای پیدا نشد؛ این‌ها "
         "گزینه‌های جایگزین با وضعیت نامشخص‌اند."
         if payload.get("selection_mode") == "fallback_unknown" else ""),
        "",
    ]
    for item in payload.get("items", []):
        # Effective speed, sustained preferred -- the same figure
        # the bot shows. Previously this printed the burst
        # speed_mbps with a capped flag from either field, so a
        # sustained 5Mbps config with a capped burst read
        # ">=50.00 Mbps" here and 5.00 in the bot.
        sustained = item.get("sustained_mbps")
        burst = item.get("speed_mbps")
        value = sustained if sustained is not None else burst
        capped = (item.get("sustained_capped")
                  if sustained is not None
                  else item.get("speed_capped"))
        if value is None:
            speed = "سرعت دانلود نامشخص"
        elif float(value) <= 0:
            speed = "سرعت دانلود عملاً صفر (دانلود کامل نشد)"
        else:
            speed = ("سرعت دانلود %s%s%.2f Mbps" % (
                "پایدار " if sustained is not None
                else "(تست کوتاه) ",
                "≥" if capped else "",
                min(float(value), core.MAX_REPORTED_MBPS)))
        latency = ("پینگ اسکنر %.0fms" % item["latency_ms"]
                   if item.get("latency_ms") is not None
                   and float(item["latency_ms"]) >= 0
                   else "پینگ اسکنر نامشخص")
        lines.append("%d. %s — %s — %s — %s" % (
            item["rank"], item["name"], item["iran_status"],
            latency, speed))
        lines.append(item["config"])
    if not payload.get("items"):
        lines.append("کانفیگی پیدا نشد.")
    return chr(10).join(lines) + chr(10)


def select_embedded_indices(links, flags, types, cap=300,
                            per_type_reserve=30, qualities=None):
    """Indices for the embedded per-country slice (cap per country).

    Alive non-weak first (catalog order already ranks alive by
    recommendation tier/quality; `qualities` is the aligned
    quality_band string), but every non-plain type present in
    the country reserves slots: previously 300 alive-plain
    configs filled the whole slice and the Reality/gRPC
    country+type subscriptions were empty even though
    type_counts advertised thousands. Proven-weak alive plain
    no longer fills the slice ahead of strong non-plain or
    TCP plain alternatives; it backfills only. Reserve is at
    most half the slice, shared across non-plain types."""
    qualities = qualities or ""

    def flag(i):
        return flags[i] if i < len(flags) else "0"

    def typ(i):
        return types[i] if i < len(types) else "9"

    def flag_rank(i):
        return 0 if flag(i) == "2" else 1 if flag(i) == "1" else 2

    def quality(i):
        if i < len(qualities) and qualities[i].isdigit():
            return int(qualities[i])
        return 2 if flag(i) == "2" else 9

    def order_key(i):
        # Alive non-weak (plain first), alive weak, TCP plain,
        # TCP other, untested plain, untested other; catalog
        # order (quality-ranked) inside each group.
        weak = 1 if (flag(i) == "2" and quality(i) >= 3) else 0
        return (flag_rank(i) + weak, 0 if typ(i) == "0" else 1, i)

    valid = [i for i in range(len(links)) if str(links[i]).strip()]
    if len(valid) <= cap:
        return sorted(valid, key=order_key)
    by_type = {}
    for i in valid:
        by_type.setdefault(typ(i), []).append(i)
    non_plain = [t for t in sorted(by_type) if t != "0"]
    per = 0
    if non_plain and cap > 1:
        per = min(per_type_reserve, max(1, (cap // 2) // len(non_plain)))
    reserve = sum(min(per, len(by_type[t])) for t in non_plain)
    picked, seen = [], set()

    def take(idxs, limit):
        for i in idxs:
            if len(picked) >= limit:
                return
            if i not in seen:
                seen.add(i)
                picked.append(i)

    # Alive non-weak plain, leaving room for the type reserve.
    take([i for i in valid if flag(i) == "2" and typ(i) == "0"
          and quality(i) < 3], cap - reserve)
    # Best (alive non-weak, then catalog order) of each
    # non-plain type, Reality/gRPC included.
    for t in non_plain:
        best = sorted(by_type[t], key=order_key)
        already = sum(1 for i in picked if typ(i) == t)
        take(best, min(cap, len(picked) + max(0, per - already)))
    # Backfill by overall priority.
    take(sorted(valid, key=order_key), cap)
    return sorted(picked, key=order_key)


# --- GitHub-hosted subscriptions (میلاد test, 2026-12-27) ---
# Cloudflare /sub/* imports kept failing in v2rayNG, so subs move
# to raw.githubusercontent.com files committed in this repo.
# میلاد confirmed the DE GitHub sub imports in v2rayNG
# (2026-12-27), so every sub is published this way: all, alive,
# each country, each type, and each country+type combination.
# Only the personal (mine/) sub stays on the Worker.
_SUB_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_SUB_KEEP_PARAMS = {
    "type", "security", "sni", "host", "path", "serviceName", "flow",
    "fp", "alpn", "pbk", "sid", "encryption", "allowInsecure",
    "insecure", "headerType", "seed", "mode", "obfs",
    "obfs-password", "ports", "upmbps", "downmbps"}
_SUB_FP = {"chrome", "firefox", "safari", "ios", "android", "edge",
           "360", "qq", "random", "randomized"}
_SUB_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}


def _b64url_encode_text(text):
    return base64.urlsafe_b64encode(
        text.encode()).decode().rstrip("=")


def _b64_decode_text(text):
    x = str(text).replace("-", "+").replace("_", "/")
    x += "=" * ((4 - len(x) % 4) % 4)
    return base64.b64decode(x, validate=False).decode()


def sanitize_config_for_sub(raw):
    """Mirror worker.js sanitizeConfigForSub: v2rayNG-safe config
    or "" (unique ASCII name is added by subscription_lines)."""
    cfg = str(raw or "").strip()
    if not cfg or len(cfg) > 8192 or re.search(r"[\x00-\x1f\x7f]", cfg):
        return ""
    if "://" not in cfg:
        return ""
    scheme = cfg.split("://", 1)[0].lower()
    if scheme == "hy2":
        scheme = "hysteria2"
    if scheme not in ("vless", "vmess", "trojan", "ss", "hysteria2"):
        return ""
    cfg = scheme + cfg[cfg.index("://"):]
    if scheme == "vmess":
        try:
            j = json.loads(_b64_decode_text(cfg[8:].split("#")[0]))
            port = int(j.get("port"))
            if not j.get("add") or not _SUB_UUID_RE.match(
                    str(j.get("id") or "")) or not 1 <= port <= 65535:
                return ""
            net = str(j.get("net") or "tcp").lower()
            if net not in ("tcp", "ws", "grpc", "http", "h2",
                           "quic", "kcp"):
                return ""
            try:
                aid = str(int(j.get("aid") or 0))
            except (TypeError, ValueError):
                aid = "0"
            clean = {"v": "2", "ps": "config", "add": str(j["add"]),
                     "port": str(port), "id": str(j["id"]), "aid": aid,
                     "scy": str(j.get("scy") or "auto"), "net": net,
                     "type": str(j.get("type") or "none"),
                     "host": str(j.get("host") or ""),
                     "path": str(j.get("path") or ""),
                     "tls": str(j.get("tls") or ""),
                     "sni": str(j.get("sni") or ""),
                     "alpn": str(j.get("alpn") or ""),
                     "fp": str(j.get("fp") or "")}
            if clean["fp"] and clean["fp"] not in _SUB_FP:
                clean["fp"] = ""
            # v2rayNG expects standard base64 (with padding) for
            # vmess payloads; urlsafe/no-padding breaks some imports.
            return "vmess://" + base64.b64encode(json.dumps(
                clean, separators=(",", ":")).encode()).decode()
        except Exception:
            return ""
    try:
        u = urllib.parse.urlsplit(cfg)
        port = u.port
    except Exception:
        return ""
    if not u.hostname or not u.username or not port \
            or not 1 <= port <= 65535:
        return ""
    username = urllib.parse.unquote(u.username)
    if scheme == "vless" and not _SUB_UUID_RE.match(username):
        return ""
    if scheme == "ss":
        params0 = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        if any(k == "plugin" for k, _v in params0):
            return ""
        try:
            dec = _b64_decode_text(username)
            if dec.split(":")[0].lower() not in _SUB_SS_METHODS:
                return ""
            username = _b64url_encode_text(dec)
        except Exception:
            return ""
    params = [(k, v) for k, v in urllib.parse.parse_qsl(
        u.query, keep_blank_values=True) if k in _SUB_KEEP_PARAMS]
    pdict = dict(params)
    enc = pdict.get("encryption")
    if enc and enc != "none":
        return ""
    typ = (pdict.get("type") or "").lower()
    if typ == "raw":
        params = [(k, "tcp" if k == "type" else v) for k, v in params]
    elif typ and typ not in ("tcp", "ws", "grpc", "httpupgrade",
                             "xhttp", "http", "h2", "quic", "kcp"):
        return ""
    sec = (pdict.get("security") or "").lower()
    if sec and sec not in ("none", "tls", "reality"):
        return ""
    if sec == "reality":
        # Reality without a valid public key / short id is
        # unimportable in v2rayNG and can fail the whole sub.
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}",
                            pdict.get("pbk") or ""):
            return ""
        sid = pdict.get("sid") or ""
        if sid and not re.fullmatch(r"[0-9a-fA-F]{2,16}", sid):
            return ""
    if (pdict.get("headerType") or "none") not in ("none", "http"):
        params = [(k, v) for k, v in params if k != "headerType"]
    if (pdict.get("mode") or "auto") not in (
            "auto", "gun", "multi", "packet-up", "stream-one",
            "stream-up"):
        params = [(k, v) for k, v in params if k != "mode"]
    params = [(k, {"true": "1", "false": "0"}.get(v.lower(), v)
               if k in ("allowInsecure", "insecure") else v)
              for k, v in params]
    fp = (pdict.get("fp") or "").lower()
    if fp and fp not in _SUB_FP:
        params = [(k, v) for k, v in params if k != "fp"]
    flow = pdict.get("flow") or ""
    if flow and flow != "xtls-rprx-vision":
        params = [(k, v) for k, v in params if k != "flow"]
    if scheme == "vless" and "encryption" not in pdict:
        params.append(("encryption", "none"))
    host = u.hostname
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    netloc = "%s@%s:%d" % (urllib.parse.quote(username, safe=""),
                           host, port)
    if u.password and scheme != "ss":
        netloc = "%s:%s@%s:%d" % (
            urllib.parse.quote(username, safe=""),
            urllib.parse.quote(urllib.parse.unquote(u.password), safe=""),
            host, port)
    out = urllib.parse.urlunsplit((
        scheme, netloc, u.path or "",
        urllib.parse.urlencode(params), ""))
    if re.search(r"[^\x00-\x7f]| ", out):
        return ""
    return out


def _sub_server_key(sanitized):
    cfg = core.parse_config(sanitized)
    if cfg is None:
        return None
    return (core.norm_host(cfg.host), cfg.port)


def subscription_lines(configs, max_per_server=0):
    """Sanitized, deduped, one config per line, unique ASCII
    names, at most `max_per_server` credentials per server
    host:port (input order is ranked, so the best copies win;
    ten credentials on one overloaded server help nobody)."""
    seen, lines, per_server = set(), [], {}
    for raw in configs or []:
        cfg = sanitize_config_for_sub(raw)
        if not cfg or cfg in seen:
            continue
        if max_per_server:
            key = _sub_server_key(cfg)
            if key is not None:
                if per_server.get(key, 0) >= max_per_server:
                    continue
                per_server[key] = per_server.get(key, 0) + 1
        seen.add(cfg)
        name = "config-%d" % (len(lines) + 1)
        if cfg.startswith("vmess://"):
            # v2rayNG base64-decodes everything after vmess://;
            # a #name fragment makes every VMess line unparseable
            # and it silently drops them on import (میلاد's parts
            # imported short by exactly their VMess counts).
            # The name belongs in the JSON "ps" field instead.
            j = json.loads(_b64_decode_text(cfg[8:]))
            j["ps"] = name
            lines.append("vmess://" + base64.b64encode(json.dumps(
                j, separators=(",", ":")).encode()).decode())
        else:
            lines.append("%s#%s" % (cfg, name))
    return lines


def _body_from_lines(lines):
    if not lines:
        return ""
    return base64.b64encode(
        ("\n".join(lines) + "\n").encode()).decode()


def subscription_body(configs, max_per_server=0):
    """Standard base64 sub: one config per line inside, LF endings."""
    return _body_from_lines(subscription_lines(
        configs, max_per_server=max_per_server))


# v2rayNG chokes on the full all-sub (11k+ configs, ~3 MB):
# import/update stalls or fails on phones. Split it into
# phone-sized parts; subs/all stays for clients that cope.
ALL_SUB_PART_SIZE = 2000
SCAN_SUB_PART_SIZE = 5000  # میلاد scans these batch by batch himself
MANUAL_ALIVE_FILE = "manual_alive.txt"


def load_manual_alive_configs(directory):
    """Configs میلاد verified himself (laptop real-delay test),
    one link per line in manual_alive.txt. They head subs/alive
    on every scan so a scheduled run never drops them; sanitize
    + dedupe in subscription_lines drops invalid/duplicates."""
    try:
        with open(os.path.join(directory, MANUAL_ALIVE_FILE),
                  encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except Exception:
        return []
    return re.findall(
        r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s]+", text)


def build_github_sub_files(payload, catalog=None, manual_configs=None):
    """{relative path: base64 body} for every sub, from the
    embedded catalog slice + alive pool in latest_top10 payload
    (same configs/counts the Worker /sub/* served). Every country,
    type and country+type file is built, empty ones included, so
    no bot sub link ever 404s.

    Ordering: every sub is globally ranked (alive non-weak
    first, plain type first, then catalog quality order), not
    grouped by largest country as before, so subs/all and
    subs/type/plain start with the best configs overall and
    proven-weak alive configs tail their sub."""
    # Full catalog, NOT the embedded <=300/country slice in
    # payload: that cap silently cut ~81k unique configs to
    # ~11k in subs (میلاد, 2026-12-29). Embedded slice remains
    # only for the bot's in-JSON lists.
    countries = (catalog or payload).get("countries") or {}
    rows = []  # (code, type_key, alive, config, quality, order)
    order = 0
    for code, entry in countries.items():
        if not isinstance(entry, dict):
            continue
        links = str(entry.get("links") or "").split("\n")
        flags = str(entry.get("flags") or "")
        types = str(entry.get("types") or "")
        qualities = str(entry.get("qualities") or "")
        for i, link in enumerate(links):
            if not link.strip():
                continue
            t = types[i] if i < len(types) else "9"
            try:
                type_key = CATALOG_TYPE_KEYS[int(t)]
            except (ValueError, IndexError):
                type_key = "other"
            quality = (int(qualities[i])
                       if i < len(qualities)
                       and qualities[i].isdigit() else
                       2 if i < len(flags) and flags[i] == "2" else 9)
            rows.append((code, type_key,
                         i < len(flags) and flags[i] == "2", link,
                         quality, order,
                         flags[i] if i < len(flags) else "0"))
            order += 1
        for item in entry.get("items") or []:
            if isinstance(item, dict) and item.get("config"):
                rows.append((code, item.get("type") or "other",
                             bool(item.get("alive")), item["config"],
                             int(item.get("quality_band", 2))
                             if item.get("alive") else 9, order,
                             "2" if item.get("alive")
                             else "1" if item.get("tcp_only") else "0"))
                order += 1

    def row_key(r):
        _code, type_key, alive, _link, quality, idx, flag = r
        weak = 1 if (alive and quality >= 3) else 0
        # Tunnel-alive, then TCP-only, then untested/dead.
        tier = 0 if alive else 1 if flag == "1" else 2
        return (tier, weak,
                0 if type_key == "plain" else 1, quality, idx)

    rows.sort(key=row_key)
    alive_configs = [str(i["config"]) for i in
                     payload.get("alive_pool") or []
                     if isinstance(i, dict) and i.get("config")]
    if not alive_configs:
        alive_configs = [r[3] for r in rows if r[2]]
    # میلاد's own real-delay-verified configs first (ranked by
    # his test), then scanner alive pool; dedupe downstream.
    manual_configs = list(manual_configs or [])
    alive_configs = manual_configs + alive_configs
    all_lines = subscription_lines([r[3] for r in rows])
    files = {
        "subs/all.txt": _body_from_lines(all_lines),
        # Alive sub is a recommended list: one per server.
        "subs/alive.txt": subscription_body(
            alive_configs, max_per_server=0),
    }
    codes_by_name = {}
    for code in countries:
        name = code if re.fullmatch(r"[A-Z]{2}", str(code)) else "unknown"
        codes_by_name.setdefault(name, set()).add(code)
    for name, codes in codes_by_name.items():
        files["subs/country/%s.txt" % name] = subscription_body(
            [r[3] for r in rows if r[0] in codes])
        for type_key in CATALOG_TYPE_KEYS:
            files["subs/country-type/%s-%s.txt" % (name, type_key)] = \
                subscription_body([r[3] for r in rows
                                   if r[0] in codes and r[1] == type_key])
    for type_key in CATALOG_TYPE_KEYS:
        files["subs/type/%s.txt" % type_key] = subscription_body(
            [r[3] for r in rows if r[1] == type_key])
    for i in range(0, len(all_lines), ALL_SUB_PART_SIZE):
        files["subs/all-%d.txt" % (i // ALL_SUB_PART_SIZE + 1)] = \
            _body_from_lines(all_lines[i:i + ALL_SUB_PART_SIZE])
    for i in range(0, len(all_lines), SCAN_SUB_PART_SIZE):
        files["subs/scan-%d.txt" % (i // SCAN_SUB_PART_SIZE + 1)] = \
            _body_from_lines(all_lines[i:i + SCAN_SUB_PART_SIZE])
    # No-extension alias for every sub (…/subs/country/DE):
    # میلاد asked for URLs without .txt; .txt stays as the
    # confirmed-working form. Same body, both updated per scan.
    for rel in list(files):
        files[rel[:-4]] = files[rel]
    # Counts-only index so empty categories / shrink are visible
    # without decoding every sub (423 of 1070 country-type subs
    # were empty files at the 2026-12-27 audit; the bot hides
    # empty sub links, this file is the diagnostic record).
    def _count(body):
        return (len(base64.b64decode(body).decode(
            "utf-8", "replace").splitlines()) if body else 0)
    counts = {rel: _count(body) for rel, body in files.items()
              if rel.endswith(".txt")}
    files["subs/index.json"] = json.dumps({
        "generated_at": payload.get("generated_at"),
        "all": counts.get("subs/all.txt", 0),
        "all_parts": [counts[rel] for rel in sorted(
            (r for r in counts
             if re.fullmatch(r"subs/all-\d+\.txt", r)),
            key=lambda r: int(r[9:-4]))],
        "scan_parts": [counts[rel] for rel in sorted(
            (r for r in counts
             if re.fullmatch(r"subs/scan-\d+\.txt", r)),
            key=lambda r: int(r[10:-4]))],
        "alive": counts.get("subs/alive.txt", 0),
        "manual_alive": len(subscription_lines(manual_configs)),
        "empty": sorted(rel for rel, n in counts.items() if n == 0),
        "counts": counts,
    }, ensure_ascii=False, sort_keys=True) + "\n"
    return files


def _sub_file_count(path):
    try:
        with open(path, "rb") as fh:
            body = fh.read().strip()
        if not body:
            return 0
        return len(base64.b64decode(body).decode(
            "utf-8", "replace").splitlines())
    except Exception:
        return 0


def write_github_sub_files(payload, directory, allow_shrink=False,
                           catalog=None):
    """Write every GitHub sub file under directory; return counts.
    Stale sub files from a previous catalog are removed so a
    vanished country/type never keeps serving old configs.

    Anti-shrink: the catalog gate compares catalog totals, but
    subs are built from the embedded slice + alive pool, which
    can collapse while catalog totals pass. A new all/alive sub
    far below the one on disk keeps the previous subs (and does
    not delete stale files) unless allow_shrink (forced run)."""
    files = build_github_sub_files(
        payload, catalog=catalog,
        manual_configs=load_manual_alive_configs(directory))

    def body_count(rel):
        body = files.get(rel) or ""
        return (len(base64.b64decode(body).decode(
            "utf-8", "replace").splitlines()) if body else 0)

    new_all = body_count("subs/all.txt")
    new_alive = body_count("subs/alive.txt")
    old_all = _sub_file_count(os.path.join(directory, "subs/all"))
    old_alive = _sub_file_count(os.path.join(directory, "subs/alive"))
    if not allow_shrink and (
            (old_all >= 100 and new_all < old_all * 0.5)
            or (old_alive >= 50 and new_alive < old_alive * 0.25)):
        log("GitHub subs anti-shrink: keeping previous subs "
            "(all %d->%d, alive %d->%d)"
            % (old_all, new_all, old_alive, new_alive))
        return {"_kept_previous": 1, "subs/all": old_all,
                "subs/alive": old_alive,
                "subs/all.txt": old_all, "subs/alive.txt": old_alive}
    written = {}
    for rel, body in files.items():
        target = os.path.join(directory, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="") as fh:
            fh.write(body + "\n" if body and not body.endswith("\n")
                     else body)
        os.replace(tmp, target)
        written[rel] = (0 if rel.endswith(".json") else
                        len(base64.b64decode(body).decode().splitlines())
                        if body else 0)
    subs_dir = os.path.join(directory, "subs")
    for root, _dirs, names in os.walk(subs_dir):
        for name in names:
            rel = os.path.relpath(os.path.join(root, name), directory)
            if rel.replace(os.sep, "/") not in files:
                os.remove(os.path.join(root, name))
    return written


def publish_github_subs(directory=BASE):
    """In GitHub Actions, commit+push all subs ourselves: the
    deployed workflow's commit list cannot be edited via the
    GitHub App (no Workflows permission) and only adds
    state/latest_top10. actions/checkout persists push credentials.
    Never fatal: a failed publish leaves the previous sub in place."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return False
    paths = ["subs"]
    try:
        def git(*args):
            return subprocess.run(
                ["git", "-C", directory, *args],
                capture_output=True, text=True, timeout=120)
        git("config", "user.name", "github-actions[bot]")
        git("config", "user.email",
            "41898282+github-actions[bot]@users.noreply.github.com")
        if git("add", "--", *paths).returncode != 0:
            return False
        if git("diff", "--cached", "--quiet").returncode == 0:
            log("GitHub subs unchanged")
            return True
        if git("commit", "-m",
               "Update GitHub subscription files [skip ci]").returncode:
            return False
        branch = os.environ.get("GITHUB_REF_NAME") or "main"
        git("pull", "--rebase", "origin", branch)
        ok = git("push", "origin", "HEAD:%s" % branch).returncode == 0
        log("GitHub subs publish: %s" % ("ok" if ok else "failed"))
        return ok
    except Exception as exc:
        log("GitHub subs publish failed (%s)" % type(exc).__name__)
        return False


def write_latest_top10(top10, paths, generated_at=None, funnel=None,
                       selection_mode=None, qualified_pool=None,
                       speed_pool_results=None, catalog_payload=None,
                       allow_sub_shrink=False):
    """Write latest_top10.json/.txt to every path in `paths`.

    `paths` may contain directories or explicit .json paths. JSON
    and txt are written side by side. Returns the payload.
    """
    payload = build_latest_top10_payload(
        top10, generated_at=generated_at, funnel=funnel,
        selection_mode=selection_mode)
    # Full catalog (ALL deduped configs by country) rides in
    # latest_by_country.json, which the deployed workflow commits;
    # top10 embeds only counts/meta so it stays small.
    by_country = catalog_payload or build_latest_by_country_payload(
        qualified_pool if qualified_pool is not None else top10,
        generated_at=payload["generated_at"], funnel=funnel)
    payload["country_counts"] = by_country.get("counts") or {}
    # Fallback by-country payloads carry counts/items but no
    # total/alive_total; derive them instead of publishing 0
    # (which also disarmed the catalog anti-shrink gate).
    payload["catalog_total"] = _safe_int(
        by_country.get("total")) or sum(
        max(0, _safe_int(v))
        for v in payload["country_counts"].values())
    payload["catalog_alive_total"] = by_country.get("alive_total")
    if payload["catalog_alive_total"] is None:
        payload["catalog_alive_total"] = sum(
            max(0, _safe_int(e.get("alive_count")))
            if e.get("alive_count") is not None else
            sum(1 for i in e.get("items") or []
                if isinstance(i, dict) and i.get("alive"))
            for e in (by_country.get("countries") or {}).values()
            if isinstance(e, dict))
    else:
        payload["catalog_alive_total"] = max(
            0, _safe_int(payload["catalog_alive_total"]))
    payload["type_counts"] = by_country.get("type_counts", {})
    # Embed a capped, type-diverse slice of catalog links per
    # country: latest_by_country.json is not committed by the
    # deployed workflow (404 live), so without this every
    # subscription endpoint was empty. Full catalog still rides
    # in latest_by_country.json when the workflow commits it.
    embedded = {}
    for code, entry in (by_country.get("countries") or {}).items():
        if not isinstance(entry, dict):
            continue
        # Keep blank interior lines: filtering them would shift
        # flags/types onto the wrong configs (worker.js relies on
        # index alignment). Only trailing blanks are dropped.
        links = str(entry.get("links") or "").split("\n")
        while links and not links[-1].strip():
            links.pop()
        flags = str(entry.get("flags") or "")
        types = str(entry.get("types") or "")
        qualities = str(entry.get("qualities") or "")
        if not any(x.strip() for x in links) and entry.get("items"):
            links, flags, types, qualities = [], "", "", ""
            # Fallback payload shape: synthesize links/flags/types
            # from items so embedded subs are not silently empty.
            _type_by_transport = {"ws": "2", "httpupgrade": "2",
                                  "grpc": "3", "xhttp": "4"}
            _type_by_protocol = {"trojan": "5", "vmess": "6",
                                 "ss": "7", "hysteria2": "8"}
            for _item in entry["items"]:
                if not isinstance(_item, dict) or not _item.get("config"):
                    continue
                links.append(str(_item["config"]))
                flags += "2" if _item.get("alive") else "0"
                qualities += (str(int(_item.get("quality_band", 2)))
                              if _item.get("alive") else "9")
                if str(_item.get("pattern") or "").startswith("plain_"):
                    types += "0"
                elif _item.get("security") == "reality":
                    types += "1"
                else:
                    types += _type_by_transport.get(
                        _item.get("transport"),
                        _type_by_protocol.get(_item.get("protocol"), "9"))
        picked = select_embedded_indices(
            links, flags, types, qualities=qualities)
        embedded[code] = {
            **{k: entry.get(k) for k in
               ("code", "name_fa", "flag", "count", "alive_count")},
            "links": "\n".join(links[i] for i in picked),
            "flags": "".join(flags[i] if i < len(flags) else "0"
                             for i in picked),
            "types": "".join(types[i] if i < len(types) else "9"
                             for i in picked),
            "qualities": "".join(
                qualities[i] if i < len(qualities) else "9"
                for i in picked),
            "embedded_count": len(picked),
        }
    payload["countries"] = embedded
    payload["embedded_total"] = sum(
        e.get("embedded_count", 0) for e in embedded.values())
    json_text = json.dumps(payload, ensure_ascii=False, indent=2) + chr(10)
    by_country_text = json.dumps(
        by_country, ensure_ascii=False, separators=(",", ":")) + chr(10)
    txt_text = format_latest_top10_text(payload)
    # Full deduped catalog (all ~77k configs) rides gzip+base64 in
    # latest_top10.txt, which the deployed workflow commits every
    # scan (latest_by_country.json is not committed by it, 404).
    # The laptop tester downloads this file and extracts the block
    # between the markers to ping-test EVERY config locally.
    _all_links = []
    _seen_links = set()
    for _entry in (by_country.get("countries") or {}).values():
        if not isinstance(_entry, dict):
            continue
        _entry_links = [x for x in
                        str(_entry.get("links") or "").split("\n") if x]
        if not _entry_links:
            _entry_links = [str(i["config"])
                            for i in _entry.get("items") or []
                            if isinstance(i, dict) and i.get("config")]
        for _link in _entry_links:
            _link = _link.strip()
            if _link and _link not in _seen_links:
                _seen_links.add(_link)
                _all_links.append(_link)
    if _all_links:
        _blob = base64.b64encode(gzip.compress(
            "\n".join(_all_links).encode(), compresslevel=6)).decode()
        txt_text += ("\n#CATALOG-GZIP-BEGIN count=%d\n" % len(_all_links)
                     + "\n".join(_blob[i:i + 100]
                                 for i in range(0, len(_blob), 100))
                     + "\n#CATALOG-GZIP-END\n")
    speed_pool = build_latest_speed_pool_payload(
        speed_pool_results if speed_pool_results is not None
        else (qualified_pool if qualified_pool is not None else top10),
        generated_at=payload["generated_at"], funnel=funnel)
    # Embedded copy: workflow commit list cannot be updated via
    # GitHub App (no Workflows permission), so speed pool rides
    # inside latest_top10.json which is committed every scan.
    _alive = [r for r in (qualified_pool or [])
              if getattr(r, "tunnel_ok", False)]
    _qp = select_alive_pool(_alive, limit=200)
    payload["alive_pool"] = _payload_items(_qp, limit=200)
    payload["qualified_pool"] = payload["alive_pool"]
    payload["alive_count"] = len(_alive)
    payload["qualified_count"] = len(_alive)
    payload["speed_pool"] = speed_pool["items"]
    payload["speed_pool_count"] = speed_pool["count"]
    payload["speed_pool_qualified"] = speed_pool["qualified_count"]
    json_text = json.dumps(payload, ensure_ascii=False, indent=2) + chr(10)
    speed_pool_text = json.dumps(
        speed_pool, ensure_ascii=False, indent=2) + chr(10)
    directories = []
    for path in paths:
        if path.endswith(".json"):
            json_path = path
            txt_path = path[:-5] + ".txt"
        else:
            json_path = os.path.join(path, LATEST_TOP10_JSON)
            txt_path = os.path.join(path, LATEST_TOP10_TXT)
        directory = os.path.dirname(os.path.abspath(json_path))
        os.makedirs(directory, exist_ok=True)
        directories.append((json_path, txt_path, directory))
    # Subs first, result recorded in the payload: a failed or
    # anti-shrink-kept sub write was previously swallowed
    # (`except: pass`), leaving stale subs with no trace.
    subs_info = {}
    for _json_path, _txt_path, directory in directories:
        try:
            written = write_github_sub_files(
                payload, directory, allow_shrink=allow_sub_shrink,
                catalog=by_country)
            subs_info = {
                "all": written.get("subs/all.txt", 0),
                "all_parts": [written[rel] for rel in sorted(
                    (r for r in written
                     if re.fullmatch(r"subs/all-\d+\.txt", r)),
                    key=lambda r: int(r[9:-4]))],
                "alive": written.get("subs/alive.txt", 0),
                "kept_previous": bool(written.get("_kept_previous")),
                "empty_categories": sum(
                    1 for rel, n in written.items()
                    if rel.endswith(".txt") and n == 0),
            }
        except Exception as exc:
            log("GitHub subs write failed (%s)" % type(exc).__name__)
            subs_info = {"error": type(exc).__name__}
    payload["subs"] = subs_info
    json_text = json.dumps(payload, ensure_ascii=False, indent=2) + chr(10)
    for json_path, txt_path, directory in directories:
        by_country_path = os.path.join(
            directory, LATEST_BY_COUNTRY_JSON)
        speed_pool_path = os.path.join(
            directory, LATEST_SPEED_POOL_JSON)
        # latest_top10.json last: it is the commit marker the
        # schedule guard and anti-shrink gate read (generated_at /
        # scan_version / catalog totals). Writing it first meant a
        # crash mid-write left a fresh guard timestamp over stale
        # txt/by-country files, skipping the next ~20h of scans.
        for target, text in ((txt_path, txt_text),
                             (by_country_path, by_country_text),
                             (speed_pool_path, speed_pool_text),
                             (json_path, json_text)):
            tmp = target + ".tmp"
            with open(tmp, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            os.replace(tmp, target)
    return payload


def top10_inline_keyboard():
    """Legacy inline button kept for compatibility with old messages."""
    return {"inline_keyboard": [[{
        "text": TOP10_BUTTON_TEXT,
        "callback_data": TOP10_CALLBACK_DATA,
    }]]}


def top10_reply_keyboard():
    """Collapsible buttons shown at the bottom of the Telegram chat.

    Pressing one sends its label as a normal message; the webhook
    Worker recognizes the exact text (including "⬇️ بستن دکمه‌ها",
    which removes the keyboard; /start brings it back) and answers
    without starting another scan. is_persistent False lets the
    user minimize the keyboard with Telegram's own toggle, matching
    the Worker's replyKeyboard.
    """
    return {
        "keyboard": [[{"text": "تست از اینترنت من"}],
                     [{"text": TOP10_BUTTON_TEXT},
                      {"text": PROXY_BUTTON_TEXT}],
                     [{"text": "۵۰ تای برتر اینترنت من"},
                      {"text": COUNTRIES_BUTTON_TEXT}],
                     [{"text": "نوع کانفیگ"},
                      {"text": "⬇️ بستن دکمه‌ها"}]],
        "resize_keyboard": True,
        "is_persistent": False,
    }


def split_message(text, limit=TELEGRAM_LIMIT):
    """Split into <=limit-char chunks on line boundaries. A single
    over-long line (a config link) is hard-split as a last resort."""
    if not limit or int(limit) <= 0:
        raise ValueError("split_message limit must be positive")
    limit = int(limit)
    chunks, current = [], ""
    for line in (text or "").split("\n"):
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


def send_telegram(message, token, chat_id, opener=None,
                  reply_markup=None):
    """Send message (split if needed) via Bot API.

    The collapsible bottom reply keyboard is attached to the last
    chunk by default. Returns the number of messages sent. Raises
    RuntimeError with a redacted message on failure.
    """
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is not set")
    if not chat_id:
        raise RuntimeError("TELEGRAM_CHAT_ID is not set")
    if reply_markup is None:
        reply_markup = top10_reply_keyboard()
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    open_fn = opener or urllib.request.urlopen
    chunks = split_message(message)
    sent = 0
    for index, chunk in enumerate(chunks):
        payload = {"chat_id": chat_id, "text": chunk,
                   "disable_web_page_preview": True}
        if index == len(chunks) - 1 and reply_markup:
            payload["reply_markup"] = reply_markup
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json"})
        try:
            with open_fn(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:
            raise RuntimeError(redact(
                "Telegram send failed: %s" % exc, token))
        if not isinstance(data, dict) or not data.get("ok"):
            raise RuntimeError(redact(
                "Telegram API error: %s" % (
                    data.get("description", data)
                    if isinstance(data, dict) else type(data).__name__),
                token))
        sent += 1
    return sent

def register_owner_with_worker(token, chat_id, opener=None):
    """Register owner chat id for admin-only /users in the Worker.

    Signed with the bot token (held only by scanner + Worker);
    the id is never printed. Best-effort: failure must not fail
    the scan.
    """
    if not token or not chat_id:
        return False
    base = os.environ.get(
        "WORKER_URL",
        "https://iran-config-scanner-bot.annalisa81h.workers.dev"
    ).rstrip("/")
    sig = hmac.new(token.encode(), ("owner:%s" % chat_id).encode(),
                   hashlib.sha256).hexdigest()
    body = json.dumps({"chat_id": str(chat_id), "sig": sig}).encode()
    req = urllib.request.Request(
        base + "/api/owner-register", data=body,
        headers={"Content-Type": "application/json"})
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        return bool(isinstance(data, dict) and data.get("ok"))
    except Exception:
        return False


def parallel(items, fn, workers, deadline):
    """Run fn over items; return results completed by deadline.

    as_completed gets the remaining time as its timeout: without
    it, a stage where every worker hangs never re-checks the
    deadline. Running workers are not killed (threads cannot be),
    so callers' fn must still carry its own socket/process
    timeout; queued futures are cancelled.
    """
    items = list(items or [])
    out = []
    if not items:
        return out
    if deadline is not None and time.time() >= deadline:
        # Do not even submit: with 77k TCP probes queued past the
        # deadline, workers still started probing (and DNS
        # resolving) in the background during later stages.
        log("Deadline guard hit; stopping this stage early.")
        return out
    pool = ThreadPoolExecutor(max_workers=max(1, int(workers)))
    try:
        futures = {pool.submit(fn, it): it for it in items}
        timeout = None
        if deadline is not None:
            timeout = max(0.0, deadline - time.time())
        try:
            for fut in as_completed(futures, timeout=timeout):
                try:
                    out.append(fut.result())
                except Exception as exc:
                    log("worker error: %s" % type(exc).__name__)
        except Exception:
            log("Deadline guard hit; stopping this stage early.")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return out


def build_source_stats(tagged, configs, alive, selected, working,
                       finalists, top10, health=None):
    """Per-source funnel counts for logs/summary (not Telegram).

    Every configured source is seeded, even one that fetched
    zero configs: previously a dead/emptied source simply never
    appeared in the funnel, so 126 configured sources could
    silently shrink with no trace. `health` (from
    fetch_prioritized_links) stamps each row's fetch status."""
    stats = {}

    def entry(sid, label=""):
        if sid not in stats:
            stats[sid] = {"source": label or sid, "fetched": 0,
                          "after_dedup": 0, "tcp_alive": 0,
                          "tunnel_selected": 0, "working": 0,
                          "finalist": 0, "top10": 0,
                          "status": "unknown"}
        if label:
            stats[sid]["source"] = label
        return stats[sid]

    for _priority, label, _url, sid in ordered_preset_sources():
        entry(sid, label)
    for sid, row in (health or {}).items():
        if isinstance(row, dict):
            entry(sid, row.get("label") or "")["status"] = (
                row.get("status") or "unknown")
    for item in tagged or []:
        label = item[1] if len(item) > 1 else ""
        sid = item[3] if len(item) > 3 else label
        entry(sid, label)["fetched"] += 1
    for cfg in configs or []:
        sid = getattr(cfg, "source_id", "") or getattr(
            cfg, "source_label", "") or "unknown"
        entry(sid, getattr(cfg, "source_label", ""))["after_dedup"] += 1
    for field, rows in (("tcp_alive", alive),
                        ("tunnel_selected", selected),
                        ("working", working),
                        ("finalist", finalists),
                        ("top10", top10)):
        for res in rows or []:
            entry(source_id(res), source_label(res))[field] += 1
    return stats


def source_health_summary(health, streaks=None):
    """Compact funnel summary of configured-source health:
    counts by fetch status plus the empty/failed source labels
    (dead-source candidates). `streaks` maps source_id ->
    consecutive empty/failed scans (see record_source_health);
    sources at >=3 are listed separately as prune candidates
    for manual removal from the configured lists -- fetching
    is never auto-disabled, a source can come back."""
    health = health or {}
    streaks = streaks or {}
    summary = {"configured": len(ordered_preset_sources()),
               "reported": len(health), "ok": 0, "partial": 0,
               "empty": 0, "failed": 0, "deadline": 0,
               "with_configs": 0, "empty_sources": [],
               "failed_sources": [], "deadline_sources": [],
               "prune_candidates": []}
    for sid, row in health.items():
        if not isinstance(row, dict):
            continue
        status = row.get("status") or "unknown"
        label = row.get("label") or sid
        if status in summary:
            summary[status] += 1
        if (row.get("count") or 0) > 0:
            summary["with_configs"] += 1
        if status in ("empty", "failed", "deadline"):
            summary[status + "_sources"].append(label)
        if status in ("empty", "failed") and (
                streaks.get(sid, 0) >= 3):
            summary["prune_candidates"].append(label)
    for key in ("empty_sources", "failed_sources",
                "deadline_sources", "prune_candidates"):
        summary[key] = sorted(summary[key])
    return summary


def record_source_health(state, health, now_ts=None):
    """Persist per-source empty/failed streaks in state and
    return {source_id: streak}. Entries for sources no longer
    configured, or not seen for 30 days, are pruned so state
    cannot accumulate dead-source history forever. A deadline
    miss is inconclusive: it neither extends nor resets a
    streak. Aggregate labels/status only, no URLs."""
    now_ts = time.time() if now_ts is None else now_ts
    configured = {sid for _p, _l, _u, sid
                  in ordered_preset_sources()}
    stored = state.get("source_health")
    if not isinstance(stored, dict):
        stored = {}
    kept = {}
    for sid, row in stored.items():
        if sid not in configured or not isinstance(row, dict):
            continue
        if _safe_float(row.get("last_seen")) < now_ts - 30 * 86400:
            continue
        kept[sid] = row
    streaks = {}
    for sid, row in (health or {}).items():
        if sid not in configured or not isinstance(row, dict):
            continue
        status = row.get("status") or "unknown"
        prev = kept.get(sid) or {}
        streak = max(0, _safe_int(prev.get("empty_streak")))
        if status in ("empty", "failed"):
            streak += 1
        elif status in ("ok", "partial"):
            streak = 0
        kept[sid] = {"label": row.get("label") or sid,
                     "status": status,
                     "count": max(0, _safe_int(row.get("count"))),
                     "empty_streak": streak,
                     "last_seen": now_ts}
        streaks[sid] = streak
    state["source_health"] = kept
    return streaks


def log_source_stats(stats, log_fn=None):
    log_fn = log_fn or log
    empty, failed, deadline = [], [], []
    for sid in sorted(stats):
        row = stats[sid]
        status = row.get("status") or "unknown"
        if status == "empty":
            empty.append(row["source"])
        elif status == "failed":
            failed.append(row["source"])
        elif status == "deadline":
            deadline.append(row["source"])
        log_fn(
            "Source %s [%s]: status=%s fetched=%d dedup=%d "
            "tcp_alive=%d tunnel_selected=%d working=%d "
            "finalist=%d top10=%d"
            % (row["source"], sid, status, row["fetched"],
               row["after_dedup"], row["tcp_alive"],
               row["tunnel_selected"], row["working"],
               row["finalist"], row["top10"]))
    configured = {sid for _p, _l, _u, sid
                  in ordered_preset_sources()}
    log_fn("Source health: %d configured, %d with configs, "
           "%d empty, %d failed, %d deadline-missed"
           % (len(configured),
              sum(1 for sid, r in stats.items()
                  if sid in configured and r["fetched"] > 0),
              len(empty), len(failed), len(deadline)))
    for name, labels in (("empty", empty), ("failed", failed),
                         ("deadline", deadline)):
        if labels:
            log_fn("Sources %s (%d): %s"
                   % (name, len(labels),
                      ", ".join(sorted(labels)[:40])))


def schedule_guard_skip(latest_path, guard_minutes, now=None):
    """True when a non-forced run should skip: a scan with the
    current SCAN_VERSION already completed within guard_minutes.
    GitHub schedules are delayed/dropped at minute 0, so the
    workflow attempts several off-peak times per hour and this
    guard (20h floor in code) makes the actual scan+Telegram
    message roughly daily, also deduping cron-job.org dispatch. A version change
    or a missing/stale latest file always runs."""
    if not guard_minutes or guard_minutes <= 0:
        return False
    try:
        with open(latest_path, encoding="utf-8") as fh:
            payload = json.load(fh)
        generated = datetime.datetime.fromisoformat(
            str(payload.get("generated_at") or "").replace("Z", "+00:00"))
        if generated.tzinfo is None:
            generated = generated.replace(
                tzinfo=datetime.timezone.utc)
    except Exception:
        return False
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    age = (now - generated).total_seconds()
    # A version change always runs (new behaviour must build a
    # fresh catalog immediately, not wait out the daily guard).
    if payload.get("scan_version") != SCAN_VERSION:
        return False
    # Daily alive catalog: scheduled hourly attempts are deduped
    # to one full scan per ~20h (manual force bypasses guard).
    return 0 <= age < max(guard_minutes, 20 * 60) * 60


def catalog_gate_reason(previous, catalog):
    """Why a new catalog must not overwrite the previous one, or
    None. A partial fetch / tunnel-stage / geo failure must not
    replace a good catalog and then lock in for ~20h via the
    daily guard. Checks total, tunnel-alive, geo-known and
    distinct-country counts (geo failure alone leaves total
    unchanged while collapsing every country into "??").
    Manual --force bypasses this gate in main(), so a
    permanently shrunk source set can recover.

    Totals are derived from whichever shape each side carries:
    the previous latest_top10.json may predate catalog_total /
    catalog_alive_total (only country_counts + embedded
    countries), and reading only the explicit fields silently
    disarmed the gate for exactly that file.
    """
    if not isinstance(previous, dict) or not isinstance(catalog, dict):
        return None

    def counts_of(mapping):
        for key in ("country_counts", "counts"):
            value = mapping.get(key)
            if isinstance(value, dict) and value:
                return {str(k): max(0.0, _safe_float(v))
                        for k, v in value.items()}
        countries = mapping.get("countries")
        if isinstance(countries, dict) and countries:
            out = {}
            for code, entry in countries.items():
                if isinstance(entry, dict):
                    out[str(code)] = max(
                        0.0, _safe_float(entry.get("count")))
            return out or None
        return None

    def total_of(mapping, counts, *keys):
        for key in keys:
            value = _safe_float(mapping.get(key))
            if value > 0:
                return value
        return sum(counts.values()) if counts else 0.0

    def alive_of(mapping, *keys):
        for key in keys:
            value = _safe_float(mapping.get(key))
            if value > 0:
                return value
        alive_counts = mapping.get("alive_counts")
        if isinstance(alive_counts, dict) and alive_counts:
            return sum(max(0.0, _safe_float(v))
                       for v in alive_counts.values())
        countries = mapping.get("countries")
        if isinstance(countries, dict):
            return sum(max(0.0, _safe_float(e.get("alive_count")))
                       for e in countries.values()
                       if isinstance(e, dict))
        return 0.0

    prev_counts = counts_of(previous)
    new_counts = counts_of(catalog)
    prev_total = total_of(previous, prev_counts,
                          "catalog_total", "total")
    new_total = total_of(catalog, new_counts, "total", "catalog_total")
    if prev_total >= 100 and new_total < prev_total * 0.5:
        return ("total %d < 50%% of previous %d"
                % (new_total, prev_total))
    prev_alive = alive_of(previous, "catalog_alive_total",
                          "alive_total")
    new_alive = alive_of(catalog, "alive_total",
                         "catalog_alive_total")
    if prev_alive >= 50 and new_alive < prev_alive * 0.25:
        return ("alive %d < 25%% of previous %d"
                % (new_alive, prev_alive))
    if prev_counts:
        prev_known = prev_total - prev_counts.get("??", 0.0)
        if prev_known >= 100:
            if not new_counts:
                return ("geo-known 0 < 50%% of previous %d "
                        "(no country counts)" % prev_known)
            new_known = new_total - new_counts.get("??", 0.0)
            if new_known < prev_known * 0.5:
                return ("geo-known %d < 50%% of previous %d"
                        % (new_known, prev_known))
        prev_countries = sum(
            1 for code, n in prev_counts.items()
            if code != "??" and n > 0)
        if prev_countries >= 20:
            new_countries = sum(
                1 for code, n in (new_counts or {}).items()
                if code != "??" and n > 0)
            if new_countries < prev_countries * 0.5:
                return ("countries %d < 50%% of previous %d"
                        % (new_countries, prev_countries))
    return None

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--send-telegram", action="store_true")
    ap.add_argument("--output-dir", default=os.path.join(BASE, "output"))
    ap.add_argument("--core", default=os.environ.get(
        "SING_BOX_PATH", DEFAULT_CORE_PATH))
    ap.add_argument("--state-file", default=os.path.join(
        BASE, STATE_FILENAME))
    # Guard is ON by default: the deployed workflow still runs
    # hourly at minute 0 and does not pass --guard-minutes, and
    # its concurrency group queues (not cancels) overlapping
    # runs, so a scheduled/cron-job.org run queued behind a
    # manual run used to redo the whole scan right after it.
    # schedule_guard_skip expands this to ~20h (daily catalog);
    # a SCAN_VERSION bump or --force always runs.
    ap.add_argument("--guard-minutes", type=int, default=50,
                    help="skip if a current-version scan completed "
                         "within this many minutes (schedule dedupe)")
    ap.add_argument("--force", action="store_true",
                    help="run even if the daily guard would skip")
    args = ap.parse_args(argv)
    forced = (args.force or os.environ.get("SCAN_FORCE") == "1"
              # Manual Run workflow always runs, even without the
              # force checkbox; only scheduled runs are daily.
              or os.environ.get("GITHUB_EVENT_NAME")
              == "workflow_dispatch")
    if not forced and schedule_guard_skip(
            os.path.join(BASE, LATEST_TOP10_JSON),
            args.guard_minutes):
        log("Schedule guard: recent scan already completed; "
            "skipping duplicate run.")
        print(json.dumps({"ok": True, "skipped": "schedule_guard"}))
        return 0
    started = time.time()
    deadline = started + DEADLINE_SECONDS
    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)
    if not os.path.isfile(args.core):
        print(json.dumps({"ok": False,
                          "error": "sing-box core missing: " + args.core}))
        return 1

    # Fetch (prioritised sources) + dedup-first, before any test.
    state = load_state(args.state_file)
    pool_links = pool_tagged_links(state)
    log("Rolling pool: %d qualified configs carried over" % len(pool_links))
    source_health = {}
    tagged = pool_links + fetch_prioritized_links(
        deadline=started + FETCH_DEADLINE_SECONDS,
        health_out=source_health)
    health_streaks = record_source_health(state, source_health)
    fetch_done_at = time.time()
    configs, stats = prepare_prioritized(tagged, max_per_host_port=0)
    funnel = {"fetched": stats["fetched"],
              "raw_fetched": stats["fetched"],
              "raw_fetched_sources": max(0, stats["fetched"] - len(pool_links)),
              "sources": len(ordered_preset_sources()),
              "source_health": source_health_summary(
                  source_health, health_streaks),
              "parsed": stats["parsed"],
              "after_dedup": len(configs),
              "duplicates_removed": stats["removed"],
              "exact_duplicates_removed": stats.get("exact_removed", 0),
              "normalized_duplicates_removed":
                  stats.get("normalized_removed", 0),
              "endpoint_duplicates_removed":
                  stats.get("endpoint_removed", 0),
              "per_host_removed": stats.get("per_host_removed", 0),
              "unparsed": stats.get("unparsed", 0),
              "per_protocol": stats["per_protocol"],
              "total": len(configs), "tcp_alive": 0, "working": 0,
              "deduped": 0, "finalists": 0, "usable": 0,
              "speed_ok": 0, "speed_failed": 0, "top10": 0,
              "iran_checked": 0,
              "iran_reachable": 0, "iran_unreachable": 0,
              "iran_unknown": 0, "iran_nodes": 0,
              "gp_checked": 0, "gp_reachable": 0,
              "gp_unreachable": 0, "gp_unknown": 0,
              "state_new": 0, "state_improved": 0}

    # Geo-classify ALL deduped configs by server country for the
    # full catalog (exit country overrides for tunnel-tested alive).
    # Geo is catalog-only; cap it at +180s (fetch 90 + geo 90)
    # so a slow RIR/DNS stage cannot eat the TCP/tunnel windows
    # (TCP ends +300, tunnel +480, speed to +540, deep to
    # +615, save reserve to hard deadline +660).
    geo_map = classify_config_countries(
        configs, state=state, deadline=started + 270)
    funnel["geo_known"] = sum(1 for v in geo_map.values() if v)
    funnel["stage_seconds"] = {
        "fetch": round(fetch_done_at - started, 1),
        "geo": round(time.time() - fetch_done_at, 1)}

    # Stage 1a: TCP pre-check of ALL deduped configs. Hysteria2 is
    # UDP, so a TCP probe would wrongly kill it — pass it through.
    log("Stage 1 TCP check of ALL %d deduped configs" % len(configs))

    def tcp_probe(cfg):
        if cfg.protocol == "hysteria2":
            return cfg, (True, 500.0)
        return cfg, core.tcp_check(cfg.host, cfg.port, TCP_TIMEOUT)

    tcp = parallel(
        configs, tcp_probe, TCP_CONCURRENCY,
        min(deadline - QUALIFICATION_RESERVE_SECONDS,
            started + TCP_DEADLINE_SECONDS))
    results = {}
    alive = []
    for cfg, (ok, latency) in tcp:
        res = core.Result(config=cfg, tcp_ok=ok, tcp_latency_ms=latency,
                          latency_ms=latency if ok else -1, stage=1,
                          reason="" if ok else "TCP connect failed (stage 1)")
        results[id(cfg)] = res
        if ok:
            alive.append(res)
    funnel["stage_seconds"]["tcp"] = round(
        time.time() - fetch_done_at
        - funnel["stage_seconds"].get("geo", 0), 1)
    funnel["tcp_alive"] = len(alive)
    funnel["tcp_tested"] = len(tcp)
    funnel["dedup"] = len(configs)
    # Plain-shape scarcity diagnostics: without per-stage plain
    # counts, a 4/10 plain top-10 cannot be attributed to fetch,
    # TCP, selection, or tunnel-test losses.
    funnel["plain_total"] = sum(
        1 for c in configs if pattern_tier(c) < 2)
    funnel["plain_tcp_alive"] = sum(
        1 for r in alive if pattern_tier(r.config) < 2)
    selected = select_stage1(alive)
    funnel["plain_selected"] = sum(
        1 for r in selected if pattern_tier(r.config) < 2)
    # Split plain by shape at every stage (round-3: alive_pool
    # was 196 plain_ip + 4 plain_domain with no way to tell
    # whether domain plain was scarce in sources, lost at TCP,
    # selection, or tunnel test). Implicit-SNI domain counted
    # separately from explicit-SNI domain.
    for _stage, _items in (
            ("total", configs),
            ("tcp_alive", [r.config for r in alive]),
            ("selected", [r.config for r in selected])):
        funnel["plain_domain_" + _stage] = sum(
            1 for c in _items if pattern_tier(c) == 0)
        funnel["plain_domain_implicit_" + _stage] = sum(
            1 for c in _items
            if pattern_tier(c) == 0 and sni_is_implicit(c))
        funnel["plain_ip_" + _stage] = sum(
            1 for c in _items if pattern_tier(c) == 1)
    log("Stage 1: %d TCP alive of %d checked, tunnel-testing %d "
        "prioritised (%d Iran-source configs in reserved slots; "
        "Reality/Trojan/TLS:443 first, Cloudflare-WS last)"
        % (len(alive), len(tcp), len(selected),
           sum(1 for r in selected if is_iran_source(r))))

    # Stage 1b: one lightweight tunnel request per selected survivor.
    tester1 = core.TunnelTester(args.core, timeout=STAGE1_TUNNEL_TIMEOUT)
    stage1 = parallel(
        selected, lambda r: tester1.test_stage1(r.config),
        TUNNEL_WORKERS,
        min(deadline - QUALIFICATION_RESERVE_SECONDS,
            started + STAGE1_DEADLINE_SECONDS))
    tester1.kill_all()
    for res in stage1:
        res.tcp_ok = True
        results[id(res.config)] = res
    working = [r for r in results.values() if r.tunnel_ok]
    funnel["stage_seconds"]["tunnel"] = round(
        time.time() - fetch_done_at
        - funnel["stage_seconds"]["tcp"], 1)
    funnel["working"] = len(working)
    funnel["tunnel_tested"] = len(stage1)
    funnel["tunnel_ok"] = len(working)
    funnel["plain_tunnel_ok"] = sum(
        1 for r in working if pattern_tier(r.config) < 2)
    funnel["plain_domain_tunnel_ok"] = sum(
        1 for r in working if pattern_tier(r.config) == 0)
    funnel["plain_domain_implicit_tunnel_ok"] = sum(
        1 for r in working
        if pattern_tier(r.config) == 0
        and sni_is_implicit(r.config))
    funnel["plain_ip_tunnel_ok"] = sum(
        1 for r in working if pattern_tier(r.config) == 1)
    _by_pattern = {}
    for r in working:
        _p = config_pattern_class(r.config)
        _by_pattern[_p] = _by_pattern.get(_p, 0) + 1
    funnel["tunnel_ok_by_pattern"] = _by_pattern
    funnel["tunnel_selected"] = len(selected)
    # Plain shapes first so exit-IP dedup keeps the plain copy of a
    # server over a Reality/WS copy sharing the exit IP.
    working.sort(key=lambda r: (pattern_rank(r.config),
                                -candidate_score(r)))
    # Keep one backup credential per exit for speed/deep;
    # shown lists dedupe to one server/exit themselves.
    deduped = core.dedup_by_exit_ip(
        working, prefer_first=True, max_per_exit=2)
    funnel["deduped"] = len(deduped)
    log("Stage 1: %d working, %d unique exit IPs"
        % (len(working), len(deduped)))

    # Batched qualification, میلاد's pipeline order: foreign
    # TCP/tunnel ping (above) -> foreign speed test -> Iran ping
    # last, only on speed-passing candidates. Keep going until
    # target qualifies or the
    # pool/time/probe budgets are exhausted. This avoids the old
    # failure mode where 60 finalists were chosen up front but only
    # 30+15 could receive Iran evidence and the rest were excluded
    # as unknown.
    usable = sort_usable(deduped)
    funnel["usable"] = len(usable)
    funnel["usable_plain"] = sum(
        1 for r in usable if pattern_tier(r.config) < 2)
    annotate_source_success(usable, state)
    stamped = stamp_pool_evidence(usable, state)
    funnel["pool_carried"] = len(pool_links)
    funnel["evidence_stamped"] = stamped
    speed_tester = core.TunnelTester(args.core, timeout=SPEED_TIMEOUT)
    iran_nodes = None

    def speed_batch(batch, retry=False):
        # Keep the save reserve AND the deep reserve: speed
        # batches must end by deadline-45-75 so the deep phase
        # (200 configs, 40 workers) gets its full window.
        batch_deadline = min(
            deadline - IRAN_RESERVE_SECONDS - DEEP_RESERVE_SECONDS,
            time.time() + (12 if retry else 25))
        if batch_deadline <= time.time():
            # Never tested is not "failed": marking it failed
            # penalised untested plain configs in ranking/stats.
            for res in batch:
                if getattr(res, "speed_status", "unknown") \
                        == "unknown":
                    res.speed_status = "skipped"
            return
        parallel(
            batch,
            lambda r: speed_tester.measure_speed(
                r,
                max_bytes=(SPEED_RETRY_MAX_BYTES if retry
                           else SPEED_MAX_BYTES),
                timeout=(SPEED_RETRY_TIMEOUT if retry
                         else SPEED_TIMEOUT)),
            SPEED_WORKERS, batch_deadline)
        for res in batch:
            if getattr(res, "speed_status", "unknown") == "unknown":
                res.speed_status = "skipped"

    def usability_batch(batch):
        remaining = deadline - time.time()
        if remaining <= IRAN_RESERVE_SECONDS + 5:
            return
        # 200 configs / 40 workers = 5 waves; each wave is
        # probes (<=2x6s worst) + 8s sustained window, typically
        # far less. Cap at the deep reserve + save boundary.
        batch_deadline = min(
            deadline - IRAN_RESERVE_SECONDS,
            time.time() + DEEP_RESERVE_SECONDS + 15)
        parallel(batch,
                 lambda r: speed_tester.measure_usability(
                     r, max_bytes=DEEP_TEST_BYTES,
                     timeout=DEEP_TIMEOUT_SECONDS,
                     probe_timeout=DEEP_PROBE_TIMEOUT_SECONDS),
                 DEEP_WORKERS, batch_deadline)

    def iran_batch(batch):
        nonlocal iran_nodes
        # Keep the save/telegram reserve: probing used to be
        # allowed to run right up to the hard deadline,
        # leaving no time to write the 77k catalog.
        remaining = deadline - IRAN_RESERVE_SECONDS - time.time()
        if remaining <= 5:
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "nodes": 0,
                    "rate_limited": False}
        if iran_nodes is None:
            try:
                iran_nodes = discover_iran_nodes()
            except IranRateLimited:
                return {"checked": 0, "reachable": 0,
                        "unreachable": 0, "unknown": len(batch),
                        "nodes": 0, "rate_limited": True}
        return annotate_iran_reachability(
            usable, deadline_seconds=min(
                IRAN_CHECK_DEADLINE_SECONDS, remaining),
            max_checks=len(batch), candidates=batch, reset=False,
            nodes=iran_nodes)

    def globalping_batch(batch):
        # Keep the save/telegram reserve: probing used to be
        # allowed to run right up to the hard deadline,
        # leaving no time to write the 77k catalog.
        remaining = deadline - IRAN_RESERVE_SECONDS - time.time()
        if remaining <= 5:
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "rate_limited": False}
        return annotate_globalping_reachability(
            usable, deadline_seconds=min(
                GLOBALPING_DEADLINE_SECONDS, remaining),
            max_checks=len(batch), candidates=batch, reset=False)

    def cho_batch(batch):
        # Keep the save/telegram reserve: probing used to be
        # allowed to run right up to the hard deadline,
        # leaving no time to write the 77k catalog.
        remaining = deadline - IRAN_RESERVE_SECONDS - time.time()
        if remaining <= 5:
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "rate_limited": False}
        return annotate_checkhost_one_reachability(
            usable, batch, deadline_seconds=min(
                CHECKHOST_ONE_DEADLINE_SECONDS, remaining))

    def tls_batch(batch):
        # Keep the save/telegram reserve: probing used to be
        # allowed to run right up to the hard deadline,
        # leaving no time to write the 77k catalog.
        remaining = deadline - IRAN_RESERVE_SECONDS - time.time()
        if remaining <= 5:
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "rate_limited": False}
        return annotate_globalping_tls(
            usable, batch, deadline_seconds=min(
                GLOBALPING_TLS_DEADLINE_SECONDS, remaining))

    try:
        # میلاد pivot: NO Iran probing. Alive = tunnel works.
        # Speed/deep-test only for ranking info.
        finalists, qualification = qualify_candidates(
            usable, speed_batch, iran_batch, globalping_batch,
            tls_fn=tls_batch, cho_fn=cho_batch,
            deadline=deadline - IRAN_RESERVE_SECONDS,
            usability_fn=usability_batch,
            globalping_max=0, iran_max=0, tls_max=0, cho_max=0)
    finally:
        speed_tester.kill_all()
    funnel["finalists"] = len(finalists)
    funnel["plain_qualified"] = qualification.get("plain_qualified")
    funnel["pool_plain"] = qualification.get("pool_plain")
    funnel["pool_sources"] = qualification.get("pool_sources")
    funnel["qualification"] = qualification
    funnel["qualified"] = qualification["qualified"]
    funnel["iran_probed"] = (qualification["gp_checked"]
                             + qualification["iran_checked"]
                             + (qualification.get("cho_checked") or 0))
    funnel["qualification_batches"] = qualification["batches"]
    funnel["deduped_count"] = len(configs)
    funnel["foreign_tested"] = funnel["tunnel_tested"]
    funnel["foreign_passed"] = funnel["tunnel_ok"]
    funnel["iran_top100_selected"] = qualification.get("iran_top100_selected", 0)
    funnel["iran_top100_tested"] = qualification.get("iran_top100_tested", 0)
    funnel["iran_passed"] = qualification.get("iran_passed", 0)
    funnel["speed_passed"] = qualification.get("speed_passed", qualification["speed_ok"])
    for _k in ("deep_tested", "deep_ok", "deep_failed",
               "deep_running", "deep_youtube_ok", "deep_https_ok",
               "deep_ge5", "deep_ge2", "deep_weak"):
        funnel[_k] = qualification.get(_k, 0)
    funnel["speed_tested"] = qualification["speed_tested"]
    funnel["speed_ok"] = qualification["speed_ok"]
    funnel["speed_failed"] = qualification["speed_failed"]
    funnel["speed_retried"] = qualification["speed_retried"]
    funnel["speed_retry_ok"] = qualification["speed_retry_ok"]
    funnel["iran_checked"] = qualification["iran_checked"]
    funnel["iran_reachable"] = qualification["iran_reachable"]
    funnel["iran_unreachable"] = qualification["iran_unreachable"]
    funnel["iran_unknown"] = qualification["iran_unknown"]
    funnel["iran_nodes"] = qualification["iran_nodes"]
    funnel["iran_rate_limited"] = qualification["iran_rate_limited"]
    funnel["gp_checked"] = qualification["gp_checked"]
    funnel["gp_reachable"] = qualification["gp_reachable"]
    funnel["gp_unreachable"] = qualification["gp_unreachable"]
    funnel["gp_unknown"] = qualification["gp_unknown"]
    funnel["gp_rate_limited"] = qualification["gp_rate_limited"]
    funnel["gp_errors"] = qualification.get("gp_errors", {})
    for _k in ("tls_checked", "tls_reachable", "tls_unreachable",
               "tls_unknown", "tls_rate_limited", "tls_errors",
               "cho_checked", "cho_reachable", "cho_unreachable",
               "cho_unknown", "cho_rate_limited", "cho_errors"):
        funnel[_k] = qualification.get(_k)
    funnel["exclusion_reasons"] = qualification["exclusion_reasons"]
    iran_stats = {
        "checked": funnel["iran_checked"],
        "reachable": funnel["iran_reachable"],
        "unreachable": funnel["iran_unreachable"],
        "unknown": funnel["iran_unknown"],
        "nodes": funnel["iran_nodes"],
        "rate_limited": funnel["iran_rate_limited"]}
    gp_stats = {
        "checked": funnel["gp_checked"],
        "reachable": funnel["gp_reachable"],
        "unreachable": funnel["gp_unreachable"],
        "unknown": funnel["gp_unknown"],
        "rate_limited": funnel["gp_rate_limited"]}
    speed_stats = {
        "tested": funnel["speed_tested"], "ok": funnel["speed_ok"],
        "failed": funnel["speed_failed"],
        "retried": funnel["speed_retried"],
        "retry_ok": funnel["speed_retry_ok"]}

    annotate_previous(usable, state)
    funnel["previous_marked"] = sum(
        1 for r in usable if getattr(r, "is_previous", False))
    ranked_pool = finalists if finalists else usable
    top10, _hidden, selection_mode, qualified_count = select_alive_top(
        usable, limit=TOP_N)
    funnel["top10"] = len(top10)
    funnel["qualified"] = qualified_count
    funnel["selection_mode"] = selection_mode
    funnel["source_stats"] = build_source_stats(
        tagged, configs, alive, selected, working, finalists, top10,
        health=source_health)
    log_source_stats(funnel["source_stats"])
    log("Strict selection: %d qualified, stored %d (%s)"
        % (qualified_count, len(top10), selection_mode))

    # State is retained as scan memory/diagnostics. It no longer
    # hides configs from the button.
    state_stats = annotate_state(usable, state=state)
    funnel["state_new"] = state_stats["new"]
    funnel["state_improved"] = state_stats["improved"]
    log("State: %d known, %d new, %d improved, %d pruned"
        % (state_stats["known"], state_stats["new"],
           state_stats["improved"], state_stats["pruned"]))

    all_results = list(results.values())
    export = core.export_results(all_results, output_dir, funnel=funnel)
    generated_at = datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds")
    catalog = build_all_catalog_payload(
        configs, results, geo_map,
        generated_at=generated_at, funnel=funnel)
    funnel["catalog_total"] = catalog["total"]
    funnel["catalog_alive"] = catalog["alive_total"]
    funnel["catalog_countries"] = len(catalog["countries"])
    funnel["type_counts"] = catalog["type_counts"]
    log("Catalog: %d configs in %d countries (%d alive-tested)"
        % (catalog["total"], len(catalog["countries"]),
           catalog["alive_total"]))
    # Catalog shrink gate: a partial fetch/geo failure must not
    # overwrite a good catalog and then lock in for ~20h via the
    # daily guard. Keep previous files and fail the run instead.
    try:
        with open(os.path.join(BASE, LATEST_TOP10_JSON),
                  encoding="utf-8") as _fh:
            _previous = json.load(_fh)
    except Exception:
        _previous = {}
    _gate = catalog_gate_reason(_previous, catalog)
    if _gate and forced:
        log("Catalog gate bypassed by forced run: " + _gate)
    elif _gate:
        log("Catalog gate: %s; keeping previous files" % _gate)
        print(json.dumps({"ok": False, "skipped": "catalog_gate",
                          "reason": _gate,
                          "catalog_total": catalog["total"]}))
        return 2
    latest_payload = write_latest_top10(
        top10,
        [BASE, output_dir],
        generated_at=generated_at, funnel=funnel,
        selection_mode=selection_mode,
        qualified_pool=usable,
        speed_pool_results=usable,
        catalog_payload=catalog,
        allow_sub_shrink=forced)
    funnel["subs"] = latest_payload.get("subs") or {}
    funnel["subs_published"] = publish_github_subs(BASE)
    if (os.environ.get("GITHUB_ACTIONS") == "true"
            and not funnel["subs_published"]):
        log("GitHub subs publish FAILED; previous subs remain live")
    funnel["country_counts"] = latest_payload.get("country_counts", {})
    # Counts vs deliverable subs: country/type counts are the
    # full catalog, while GitHub subs and the bot lists are
    # built from the embedded slice (<=300/country, then
    # sanitized/deduped/capped). Record all three levels so a
    # count mismatch is attributable instead of looking like
    # lost configs.
    funnel["catalog_embedded_total"] = latest_payload.get(
        "embedded_total")
    log("Country counts (full catalog): %s" % (funnel["country_counts"],))
    log("Deliverable counts: embedded=%s subs=%s"
        % (funnel["catalog_embedded_total"], funnel["subs"]))

    try:
        from zoneinfo import ZoneInfo
        when = datetime.datetime.now(ZoneInfo("Asia/Tehran")).strftime(
            "%Y-%m-%d %H:%M")
    except Exception:
        when = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    funnel["proxy_count"] = fetch_worker_proxy_count()
    message = build_telegram_message(funnel, top10, when=when)
    shown = top10
    msg_path = os.path.join(output_dir, "telegram_message.txt")
    with open(msg_path, "w", encoding="utf-8") as fh:
        fh.write(message)

    sent = 0
    send_error = ""
    if args.send_telegram:
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
        register_owner_with_worker(token, chat_id)
        try:
            sent = send_telegram(
                message, token, chat_id,
                reply_markup=top10_reply_keyboard())
            log("Telegram: sent %d message(s) with bottom top10 button"
                % sent)
        except Exception as exc:
            send_error = redact(str(exc), token)
            log("Telegram: " + send_error)

    state_saved = False
    try:
        qualified_pool = select_alive_pool(usable, limit=200)
        update_pool(state, qualified_pool)
        update_evidence_cache(state, finalists)
        funnel["pool_size"] = len(state.get("pool") or [])
        if sent or not args.send_telegram:
            update_state(state, shown)
        save_state(args.state_file, state)
        state_saved = True
    except Exception as exc:
        log("State save failed (%s)" % type(exc).__name__)

    duration = round(time.time() - started, 1)
    summary = {"ok": True, "duration_s": duration, "funnel": funnel,
               "export": export, "telegram_sent": sent,
               "telegram_error": send_error,
               "iran_check": iran_stats, "globalping": gp_stats,
               "speed": speed_stats,
               "latest_top10": {
                   "count": latest_payload["count"],
                   "generated_at": latest_payload["generated_at"],
                   "json": os.path.join(BASE, LATEST_TOP10_JSON),
                   "txt": os.path.join(BASE, LATEST_TOP10_TXT)},
               "state": dict(state_stats, saved=state_saved,
                             shown=len(shown)),
               "output_dir": output_dir,
               "message_file": msg_path}
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if (sent or not args.send_telegram) else 2


if __name__ == "__main__":
    sys.exit(main())
