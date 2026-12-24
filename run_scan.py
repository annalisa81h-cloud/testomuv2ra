#!/usr/bin/env python3
"""Headless config scan for GitHub Actions (every 30 minutes).

Runs the MuseWarpHunter v9 logic (scanner_core.py) on a GitHub
ubuntu runner with direct egress — NOT on Van's system and NOT on
Muse's server. Fetches all preset free sources, dedup-first,
3-stage funnel (works -> Muse country -> works for Muse), hunts
until 5 clean configs, writes outputs and sends the result to
Telegram: clean configs in order with name+country, usable (risky)
separately in the same format.

Secrets come ONLY from environment variables (GitHub Actions
secrets): TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID. They are never
printed; error messages are redacted.

Usage: python3 run_scan.py [--send-telegram] [--output-dir output]
Stdlib only.
"""
import argparse
import datetime
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanner_core as core

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CORE_PATH = os.path.join(BASE, "core", "sing-box")

# Caps sized for GitHub Actions minutes: a run should normally take
# a few minutes and must stay well under the 25-minute job timeout.
TCP_CONCURRENCY = 400
TCP_TIMEOUT = 1.5
TUNNEL_WORKERS = 40
TUNNEL_TIMEOUT = 10
STAGE1_CAP = 1200       # fastest-TCP survivors that get a tunnel test
STAGE3_CAP = 240        # likeliest-clean Muse-country candidates
STAGE3_BATCH = 40       # hunt: stop early once HUNT_CLEAN_TARGET hit
HUNT_CLEAN_TARGET = 5
DEADLINE_SECONDS = 14 * 60
TOP_N = 10
TELEGRAM_LIMIT = 4096


def log(msg):
    print("[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg),
          flush=True)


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
    for i, res in enumerate(items[:TOP_N], 1):
        lines.append("%d. %s — %s %s — %.0fms" % (
            i, config_name(res), flag(res.country), res.country or "?",
            res.latency_ms if res.latency_ms >= 0 else -1))
        lines.append(res.config.raw)
    if len(items) > TOP_N:
        lines.append("… و %d تای دیگه (توی فایل خروجی هستن)"
                     % (len(items) - TOP_N))
    return lines


def build_telegram_message(funnel, clean, risky, when):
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
        "کلینی پیدا نشد ❌ این اسکن هیچ کانفیگ تمیزی نداشت.")
    lines.append("")
    lines += format_section(
        "⚠️ یوزبل‌ها (ریسکی — آی‌پی دیتاسنتری، ممکنه something went wrong بدن):",
        risky, "یوزبل ریسکی هم پیدا نشد.")
    lines.append("")
    lines.append("نکته: اسکن از سرورهای GitHub انجام شده، نه از اینترنت ایران؛ "
                 "وصل شدن از ایران تضمینی نیست. اول کلین‌ها رو امتحان کن.")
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

    # Direct egress on GitHub runners: no proxy detour, and the GUI's
    # 800ms risky-slow threshold stays as-is (core default).

    # Fetch + dedup-first (before any test)
    links = core.collect_links(core.all_preset_links(), log=log)
    configs, stats = core.prepare_configs(links, max_per_host_port=3,
                                          log=log)
    funnel = {"fetched": stats["fetched"], "parsed": stats["parsed"],
              "after_dedup": len(configs),
              "duplicates_removed": stats["removed"],
              "per_protocol": stats["per_protocol"],
              "total": len(configs), "tcp_alive": 0, "working": 0,
              "deduped": 0, "muse_country": 0, "usable": 0,
              "clean": 0, "risky": 0}

    # Stage 1a: TCP pre-check
    log("Stage 1 TCP check of %d configs" % len(configs))
    tcp = parallel(configs,
                   lambda c: (c, core.tcp_check(c.host, c.port,
                                                TCP_TIMEOUT)),
                   TCP_CONCURRENCY, deadline)
    results = {}
    alive = []
    for cfg, (ok, latency) in tcp:
        res = core.Result(config=cfg, tcp_ok=ok, tcp_latency_ms=latency,
                          latency_ms=latency if ok else -1, stage=1,
                          reason="" if ok else "TCP connect failed (stage 1)")
        results[id(cfg)] = res
        if ok:
            alive.append(res)
    alive.sort(key=lambda r: r.tcp_latency_ms)
    funnel["tcp_alive"] = len(alive)
    log("Stage 1: %d TCP alive, tunnel-testing fastest %d"
        % (len(alive), min(len(alive), STAGE1_CAP)))

    # Stage 1b: one lightweight tunnel request per survivor
    tester = core.TunnelTester(args.core, timeout=TUNNEL_TIMEOUT)
    stage1 = parallel(alive[:STAGE1_CAP],
                      lambda r: tester.test_stage1(r.config),
                      TUNNEL_WORKERS, deadline)
    for res in stage1:
        res.tcp_ok = True
        results[id(res.config)] = res
    working = [r for r in results.values() if r.tunnel_ok]
    funnel["working"] = len(working)
    deduped = core.dedup_by_exit_ip(working)
    funnel["deduped"] = len(deduped)
    log("Stage 1: %d working, %d unique exit IPs"
        % (len(working), len(deduped)))

    # Stage 2: Muse country (local filter), likeliest-clean first
    allowed = core.default_allowed_countries()
    excluded = core.parse_excluded_countries(core.DEFAULT_EXCLUDED_COUNTRIES)
    candidates = []
    for res in sorted(deduped, key=lambda r: (bool(r.ip_risky),
                                              r.latency_ms
                                              if r.latency_ms >= 0 else 1e9)):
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
    log("Stage 2: %d in Muse countries, stage-3 testing up to %d"
        % (len(candidates), min(len(candidates), STAGE3_CAP)))

    # Stage 3 in batches, hunting until HUNT_CLEAN_TARGET clean found.
    # exclude_hosting=False so risky-but-usable configs are still
    # listed separately; clean criteria are unchanged, clean sort first.
    tested = 0
    for start in range(0, min(len(candidates), STAGE3_CAP), STAGE3_BATCH):
        if time.time() > deadline:
            log("Deadline guard hit before stage-3 batch.")
            break
        batch = candidates[start:start + STAGE3_BATCH]
        parallel(batch,
                 lambda r: tester.test_stage3(r, excluded, allowed, False),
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
    tester.kill_all()

    all_results = list(results.values())
    verified = core.dedup_by_exit_ip(all_results)
    usable = sorted([r for r in verified if r.muse_usable],
                    key=core.usable_sort_key)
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
    message = build_telegram_message(funnel, clean, risky, when)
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
               "output_dir": output_dir, "message_file": msg_path}
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if (sent or not args.send_telegram) else 2


if __name__ == "__main__":
    sys.exit(main())
