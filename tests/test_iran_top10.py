import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import run_scan
import scanner_core as core


def make_result(name, *, iran="unknown", speed=-1, latency=100,
                country="TR", muse_usable=False, muse_status=403,
                ip_risky=True, host=None, source_id="test",
                source_label="test", source_priority=3,
                protocol="vless"):
    host = host or f"{name}.example.com"
    cfg = core.Config(
        raw=f"vless://00000000-0000-0000-0000-000000000000@{host}:443"
            f"?security=reality&type=tcp#{name}",
        protocol=protocol, host=host, port=443, name=name,
        params={"security": "reality", "type": "tcp"})
    cfg.source_label = source_label
    cfg.source_id = source_id
    cfg.source_priority = source_priority
    cfg.source_position = 0
    res = core.Result(
        config=cfg, tunnel_ok=True, exit_ip=f"203.0.113.{abs(hash(name)) % 200 + 1}",
        country=country, latency_ms=latency,
        muse_usable=muse_usable, muse_status=muse_status,
        ip_risky=ip_risky, ip_org="Example Hosting", ip_asn="AS64500 Example")
    res.tunnel_ok = True
    res.tcp_latency_ms = latency
    res.iran_ok = res.iran_tested = 0
    res.gp_ok = res.gp_tested = 0
    res.tls_ok = res.tls_tested = 0
    res.cho_ok = res.cho_tested = 0
    if iran == "home":
        res.gp_ok, res.gp_tested = 3, 5
        res.tls_ok, res.tls_tested = 3, 3  # corroboration
    elif iran == "datacenter":
        res.iran_ok, res.iran_tested = 3, 5
    elif iran == "fail":
        res.gp_ok, res.gp_tested = 0, 3
        res.iran_ok, res.iran_tested = 0, 5
    if speed >= 0:
        res.speed_mbps = speed
        res.speed_bytes = 1024 * 1024
        res.speed_seconds = 1.0
        res.speed_status = "ok"
    else:
        res.speed_status = "failed"
    return res


def make_plain(name, *, domain=True, port=443, fp=None, **kw):
    host = kw.pop("host", None) or (
        f"{name}.example.com" if domain else "203.0.113.99")
    res = make_result(name, host=host, **kw)
    res.config.port = port
    params = {"security": "tls", "type": "tcp"}
    if domain:
        params["sni"] = host
        params["alpn"] = "h2,http/1.1"
    if fp:
        params["fp"] = fp
    res.config.params = params
    return res


class FakeSocket:
    def __init__(self, payload):
        self.payload = payload
        self.sent = b""
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        chunk, self.payload = self.payload[:size], self.payload[size:]
        return chunk

    def close(self):
        self.closed = True


class IranTop10Tests(unittest.TestCase):
    def test_ranking_ignores_muse_country_and_hosting(self):
        # A non-Muse-country, hosting, Muse-blocked config that works
        # from Iranian home probes and is fast must beat a clean,
        # Muse-usable config with unknown Iran status.
        iran_fast = make_result(
            "iran-fast", iran="home", speed=25, latency=180,
            country="TR", muse_usable=False, muse_status=403,
            ip_risky=True)
        muse_clean = make_result(
            "muse-clean", iran="unknown", speed=50, latency=50,
            country="DE", muse_usable=True, muse_status=200,
            ip_risky=False)
        ranked = run_scan.sort_usable([muse_clean, iran_fast])
        self.assertEqual(ranked[0].config.name, "iran-fast")

    def test_iran_priority_then_speed_order(self):
        home_slow = make_result("home-slow", iran="home", speed=5)
        home_fast = make_result("home-fast", iran="home", speed=30)
        dc_fastest = make_result(
            "dc-fastest", iran="datacenter", speed=100)
        unknown_fast = make_result("unknown", iran="unknown", speed=90)
        failed = make_result("failed", iran="fail", speed=200)
        ranked = run_scan.sort_usable(
            [failed, unknown_fast, dc_fastest, home_slow, home_fast])
        self.assertEqual(
            [r.config.name for r in ranked],
            ["home-fast", "home-slow", "dc-fastest", "unknown", "failed"])

    def test_top10_exactly_ten_and_payload_fields(self):
        results = [
            make_result(f"cfg-{i}", iran="home", speed=100 - i,
                        latency=100 + i)
            for i in range(15)
        ]
        top10, hidden = run_scan.select_top(results, limit=10)
        self.assertEqual(len(top10), 10)
        self.assertEqual(hidden, 5)
        payload = run_scan.build_latest_top10_payload(
            top10, generated_at="2026-12-25T00:00:00+00:00",
            funnel={"working": 15})
        self.assertEqual(payload["count"], 10)
        self.assertEqual(
            payload["criteria"],
            "plain_first_tier2_fill_rolling_pool_iran_strong")
        first = payload["items"][0]
        self.assertEqual(first["rank"], 1)
        self.assertEqual(first["iran_status"], "alive")
        # Sanity cap: a raw 100Mbps payload-saturation artifact
        # is reported as the cap, flagged capped (round-3).
        self.assertEqual(first["speed_mbps"],
                         core.MAX_REPORTED_MBPS)
        self.assertTrue(first["speed_capped"])
        self.assertTrue(first["config"].startswith("vless://"))
        self.assertEqual(first["name"], "🇹🇷 ترکیه 1")
        self.assertEqual(first["display_name"], "🇹🇷 ترکیه 1")
        self.assertEqual(first["original_name"], "cfg-0")
        self.assertEqual(first["country_code"], "TR")
        self.assertEqual(first["country_name_fa"], "ترکیه")
        self.assertEqual(first["country_flag"], "🇹🇷")
        self.assertEqual(first["country_source"], "exit_ip")
        self.assertEqual(
            urllib.parse.unquote(
                first["config"].split("#", 1)[1]),
            "🇹🇷 ترکیه 1")
        self.assertEqual(
            len({item["display_name"] for item in payload["items"]}),
            10)

    def test_fragment_renaming_preserves_link_body(self):
        links = [
            "vless://uuid-1@example.com:443?security=reality&"
            "path=%2Fws%3Fx%3D1#old%20name",
            "trojan://p%40ss@example.com:8443?sni=example.com#old",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388"
            "?plugin=v2ray-plugin%3Bmode%3Dwebsocket#old",
            "hysteria2://secret@example.com:443?insecure=1&"
            "sni=example.com#old",
        ]
        for link in links:
            renamed = core.rename_config_link(link, "🇩🇪 آلمان 2")
            self.assertEqual(
                renamed.split("#", 1)[0], link.split("#", 1)[0])
            self.assertEqual(
                urllib.parse.unquote(renamed.split("#", 1)[1]),
                "🇩🇪 آلمان 2")
            self.assertNotIn("🇩🇪", renamed.split("#", 1)[1])

    def test_vmess_ps_renaming_preserves_other_fields(self):
        original = {
            "v": "2", "ps": "old name", "add": "example.com",
            "port": "443", "id": "uuid-2", "aid": "0",
            "net": "ws", "type": "none", "host": "cdn.example.com",
            "path": "/ws?ed=2048", "tls": "tls",
            "sni": "example.com",
        }
        encoded = base64.b64encode(json.dumps(
            original, separators=(",", ":")).encode()).decode()
        renamed = core.rename_config_link(
            f"vmess://{encoded}#old", "🇳🇱 هلند 3")
        payload, fragment = renamed[len("vmess://"):].split("#", 1)
        decoded = json.loads(base64.b64decode(payload))
        self.assertEqual(decoded.pop("ps"), "🇳🇱 هلند 3")
        original.pop("ps")
        self.assertEqual(decoded, original)
        self.assertEqual(
            urllib.parse.unquote(fragment), "🇳🇱 هلند 3")

    def test_unknown_country_and_duplicate_country_names(self):
        unknown = make_result(
            "unknown-country", iran="home", speed=10, country="")
        first_de = make_result(
            "de-one", iran="home", speed=9, country="DE")
        second_de = make_result(
            "de-two", iran="home", speed=8, country="DE")
        payload = run_scan.build_latest_top10_payload(
            [unknown, first_de, second_de],
            generated_at="2026-12-25T00:00:00+00:00")
        self.assertEqual(
            [item["display_name"] for item in payload["items"]],
            ["🏳️ کشور نامشخص 1", "🇩🇪 آلمان 2", "🇩🇪 آلمان 3"])
        self.assertEqual(payload["items"][0]["country_code"], "")
        self.assertEqual(
            payload["items"][0]["country_name_fa"], "کشور نامشخص")
        self.assertEqual(
            payload["items"][0]["country_source"], "unknown")

    def test_write_latest_top10_json_and_txt(self):
        top10 = [make_result("one", iran="home", speed=12.5)]
        with tempfile.TemporaryDirectory() as tmp:
            payload = run_scan.write_latest_top10(
                top10, [tmp],
                generated_at="2026-12-25T00:00:00+00:00")
            with open(os.path.join(tmp, "latest_top10.json"),
                      encoding="utf-8") as fh:
                saved = json.load(fh)
            with open(os.path.join(tmp, "latest_top10.txt"),
                      encoding="utf-8") as fh:
                text = fh.read()
        self.assertEqual(saved, payload)
        self.assertIn("12.50 Mbps", text)
        self.assertIn("🇹🇷 ترکیه 1", text)
        self.assertIn("vless://", text)
        self.assertEqual(
            urllib.parse.unquote(
                saved["items"][0]["config"].split("#", 1)[1]),
            "🇹🇷 ترکیه 1")

    def test_all_configured_sources_present_once(self):
        sources = run_scan.ordered_preset_sources()
        self.assertEqual(len(sources), 129)
        self.assertEqual(len({sid for *_rest, sid in sources}), 129)
        labels = [label for _p, label, _url, _sid in sources]
        self.assertEqual(labels.count("Van-sub"), 15)
        self.assertEqual(labels.count("Van-direct"), 1)
        self.assertEqual(
            sum(1 for label in labels if label.startswith("TG:")), 33)
        self.assertEqual(len(core.PRESET_SOURCES), 15)
        self.assertEqual(len(core.PRESET_CONFIGS), 20)
        self.assertEqual(len(core.EXTRA_FREE_SOURCES), 80)
        # No duplicate subscription URL or Telegram channel
        # (case-insensitive) anywhere in the configured sources.
        urls = [url for _p, _l, url, _sid in sources if url]
        self.assertEqual(len(urls), len(set(urls)))
        channels = [c.lower() for c in
                    run_scan.TELEGRAM_CHANNELS
                    + run_scan.EXTRA_TELEGRAM_CHANNELS]
        self.assertEqual(len(channels), 33)
        self.assertEqual(len(channels), len(set(channels)))
        # Curated 2026-12-26 lists outrank big aggregators.
        prio = {}
        for priority, label, _url, _sid in sources:
            prio.setdefault(label, priority)
        self.assertEqual(prio["CAA-iran-verified"], 2)
        self.assertEqual(prio["morpheus-verified-iran"], 2)
        self.assertEqual(prio["Matin-super"], 3)
        self.assertEqual(prio["Surfboard-mixed"], 5)
        self.assertEqual(prio["kort0881-trojan"], 5)

    def test_stage1_per_source_quota_prevents_crowding_out(self):
        big = [make_result(
            f"big-{i}", latency=10 + i, source_id="big",
            source_label="big", source_priority=5) for i in range(100)]
        small_a = [make_result(
            f"a-{i}", latency=500 + i, source_id="small-a",
            source_label="small-a", source_priority=5)
            for i in range(3)]
        small_b = [make_result(
            f"b-{i}", latency=600 + i, source_id="small-b",
            source_label="small-b", source_priority=5)
            for i in range(3)]
        selected = run_scan.select_stage1(
            big + small_a + small_b, cap=30, iran_reserve=0)
        counts = {}
        for res in selected:
            counts[res.config.source_id] = (
                counts.get(res.config.source_id, 0) + 1)
        self.assertEqual(len(selected), 30)
        self.assertGreaterEqual(counts["small-a"], 3)
        self.assertGreaterEqual(counts["small-b"], 3)
        self.assertLess(counts["big"], 30)

    def test_finalists_represent_sources(self):
        big = [make_result(
            f"big-{i}", latency=10 + i, source_id="big",
            source_label="big") for i in range(50)]
        small = [make_result(
            "small-0", latency=900, source_id="small",
            source_label="small")]
        finalists = run_scan.select_finalists(big + small, cap=10)
        self.assertIn("small", {r.config.source_id for r in finalists})

    def test_strict_top_does_not_pad_with_unqualified(self):
        qualified = [make_plain(
            f"q-{i}", iran="home", speed=20 - i) for i in range(3)]
        unknown_fast = make_result(
            "unknown-fast", iran="unknown", speed=999)
        iran_fail = make_result("iran-fail", iran="fail", speed=999)
        speed_fail = make_result("speed-fail", iran="home", speed=-1)
        udp_unknown = make_result(
            "udp", iran="unknown", speed=999, protocol="hysteria2")
        shown, _hidden, mode, count = run_scan.select_strict_top(
            qualified + [unknown_fast, iran_fail, speed_fail,
                         udp_unknown], limit=10)
        self.assertEqual(mode, "qualified")
        # Speed is ranking-only now: speed-fail with strong Iran
        # evidence qualifies (sinks in ranking), unknown/fail don't.
        self.assertEqual(count, 4)
        self.assertEqual(len(shown), 3)  # speed-fail excluded from top10
        self.assertTrue(all(
            run_scan.has_top10_evidence(r) for r in shown))

    def test_strict_top_fallback_only_when_zero_qualified(self):
        unknown = make_result("unknown", iran="unknown", speed=10)
        failed = make_result("failed", iran="fail", speed=999)
        shown, _hidden, mode, count = run_scan.select_strict_top(
            [failed, unknown], limit=10)
        self.assertEqual(mode, "fallback_unknown")
        self.assertEqual(count, 0)
        self.assertEqual([r.config.name for r in shown], ["unknown"])
        payload = run_scan.build_latest_top10_payload(
            shown, selection_mode=mode)
        self.assertEqual(payload["selection_mode"], "fallback_unknown")
        self.assertTrue(payload["items"][0]["alive"])

    def test_telegram_reply_keyboard_payload(self):
        captured = {}

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"ok": true}'

        def opener(req, timeout=30):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode())
            return Response()

        sent = run_scan.send_telegram(
            "hello", "TOKEN", "123", opener=opener)
        self.assertEqual(sent, 1)
        markup = captured["body"]["reply_markup"]
        button = markup["keyboard"][0][0]
        self.assertEqual(button["text"], "تست از اینترنت من")
        self.assertTrue(markup["resize_keyboard"])
        # Collapsible, matching the Worker's replyKeyboard; the
        # hide button removes it and /start restores it.
        self.assertFalse(markup["is_persistent"])
        labels = [b["text"] for row in markup["keyboard"] for b in row]
        self.assertIn("⬇️ بستن دکمه‌ها", labels)
        self.assertNotIn("inline_keyboard", markup)
        # Legacy inline keyboard remains available for old messages.
        legacy = run_scan.top10_inline_keyboard()
        self.assertEqual(
            legacy["inline_keyboard"][0][0]["callback_data"], "top10")

    def test_bounded_speed_download_measurement(self):
        body = b"x" * 4096
        payload = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n"
            b"Connection: close\r\n\r\n" + body)
        fake = FakeSocket(payload)
        times = iter([100.0, 100.2, 100.5])  # start, TTFB, end
        measured = core.http_download_via_socks(
            1080, "speed.example", "/__down?bytes=4096",
            use_tls=False, max_bytes=4096,
            _connect=lambda *_args, **_kwargs: fake,
            _clock=lambda: next(times))
        self.assertEqual(measured["status"], 200)
        self.assertEqual(measured["bytes"], 4096)
        self.assertAlmostEqual(measured["seconds"], 0.5)
        self.assertAlmostEqual(
            measured["mbps"], 4096 * 8 / 0.5 / 1_000_000)
        self.assertAlmostEqual(measured["ttfb_ms"], 200.0)
        self.assertFalse(measured["timed_out"])

    def test_batched_qualification_continues_until_ten(self):
        candidates = []
        for i in range(90):
            res = make_plain(
                f"batch-{i}", speed=-1, latency=50 + i,
                source_id=f"source-{i % 9}",
                source_label=f"source-{i % 9}")
            res.speed_status = "unknown"
            res.exit_ip = f"198.51.100.{i + 1}"
            candidates.append(res)
        speed_batches = []
        probe_batches = []

        def speed_fn(batch, retry=False):
            if not retry:
                speed_batches.append(len(batch))
            for res in batch:
                res.speed_status = "ok"
                res.speed_mbps = 20

        def iran_fn(batch):
            probe_batches.append(len(batch))
            reachable = 0
            for res in batch:
                idx = int(res.config.name.split("-")[1])
                res.iran_tested = 5
                res.iran_ok = 3 if idx % 6 == 0 else 0
                reachable += bool(res.iran_ok)
            return {"checked": len(batch), "reachable": reachable,
                    "unreachable": len(batch) - reachable,
                    "unknown": 0, "nodes": 5, "rate_limited": False}

        def gp_fn(batch):
            return {"checked": 0, "reachable": 0,
                    "unreachable": 0, "unknown": len(batch),
                    "rate_limited": False, "errors": {"http_422": len(batch)}}

        tested, stats = run_scan.qualify_candidates(
            candidates, speed_fn, iran_fn, gp_fn, target=10,
            batch_size=30, probe_batch_size=15,
            iran_max=60, globalping_max=60, log_fn=lambda *_: None)
        self.assertEqual(stats["qualified"], 10)
        self.assertGreater(len(speed_batches), 1)
        self.assertGreater(len(probe_batches), 1)
        self.assertTrue(all(size <= 15 for size in probe_batches))
        shown, _hidden, mode, count = run_scan.select_strict_top(
            tested, limit=10)
        # dc-only evidence qualifies for the pool but not top10
        # (needs eyeball majority + corroboration): honest 0 shown.
        self.assertEqual((mode, count, len(shown)),
                         ("qualified", 10, 0))

    def test_batched_qualification_stops_at_probe_budget_no_padding(self):
        candidates = []
        for i in range(40):
            res = make_result(f"budget-{i}", speed=20, latency=50 + i)
            res.exit_ip = f"203.0.113.{i + 1}"
            candidates.append(res)

        def speed_fn(_batch, retry=False):
            raise AssertionError("speed already known")

        def iran_fn(batch):
            for pos, res in enumerate(batch):
                res.iran_tested = 5
                res.iran_ok = 3 if pos == 0 else 0
            return {"checked": len(batch), "reachable": 1,
                    "unreachable": len(batch) - 1, "unknown": 0,
                    "nodes": 5, "rate_limited": False}

        def gp_fn(batch):
            return {"checked": 0, "reachable": 0,
                    "unreachable": 0, "unknown": len(batch),
                    "rate_limited": False, "errors": {"http_422": len(batch)}}

        tested, stats = run_scan.qualify_candidates(
            candidates, speed_fn, iran_fn, gp_fn, target=10,
            probe_batch_size=15, iran_max=15, globalping_max=15,
            log_fn=lambda *_: None)
        self.assertEqual(stats["qualified"], 1)
        self.assertEqual(stats["iran_checked"], 15)
        self.assertEqual(stats["gp_unknown"], 15)
        shown, _hidden, mode, count = run_scan.select_strict_top(
            tested, limit=10)
        self.assertEqual((mode, count, len(shown)),
                         ("qualified", 1, 0))
        self.assertIn("iran_unknown", stats["exclusion_reasons"])

    def test_qualification_reuses_host_port_evidence_and_retries_speed(self):
        first = make_result(
            "same-host-a", speed=-1, host="shared.example.com",
            source_id="a", source_label="a")
        second = make_result(
            "same-host-b", speed=-1, host="shared.example.com",
            source_id="b", source_label="b")
        first.exit_ip = "192.0.2.1"
        second.exit_ip = "192.0.2.2"
        for res in (first, second):
            res.speed_status = "unknown"
        iran_calls = []
        gp_calls = []

        def speed_fn(batch, retry=False):
            for res in batch:
                if retry:
                    res.speed_status = "ok"
                    res.speed_mbps = 8
                else:
                    res.speed_status = "failed"

        def iran_fn(_batch):
            raise AssertionError("positive home evidence is enough")

        def gp_fn(batch):
            gp_calls.append([r.config.name for r in batch])
            for res in batch:
                res.gp_ok, res.gp_tested = 2, 2
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0,
                    "rate_limited": False}

        _tested, stats = run_scan.qualify_candidates(
            [first, second], speed_fn, iran_fn, gp_fn, target=2,
            log_fn=lambda *_: None)
        # Same server host:port counts once (dedupe), even though
        # both configs individually qualify on shared evidence.
        self.assertEqual(stats["qualified"], 1)
        # Pool dedupes by server host:port, so only one copy is
        # speed-retried/probed.
        self.assertEqual(stats["speed_retried"], 1)
        self.assertEqual(stats["speed_retry_ok"], 1)
        self.assertEqual(len(gp_calls), 1)
        self.assertEqual(len(gp_calls[0]), 1)
        self.assertTrue(run_scan.is_strictly_qualified(first)
                        or run_scan.is_strictly_qualified(second))

    def test_weak_iran_evidence_does_not_qualify(self):
        for ok, tested in [(1, 2), (1, 5), (2, 5), (2, 3)]:
            r = make_result(f"weak-{ok}-{tested}", speed=20)
            r.gp_ok, r.gp_tested = ok, tested
            self.assertFalse(run_scan.is_strictly_qualified(r))
        for ok, tested in [(3, 5), (4, 5), (2, 2), (3, 3)]:
            r = make_result(f"strong-{ok}-{tested}", speed=20)
            r.gp_ok, r.gp_tested = ok, tested
            self.assertTrue(run_scan.is_strictly_qualified(r))

    def test_tls_corroboration_qualifies(self):
        r = make_result("tls-ok", speed=20)
        r.gp_ok, r.gp_tested = 2, 5
        r.tls_ok, r.tls_tested = 2, 3
        self.assertTrue(run_scan.is_strictly_qualified(r))
        body = run_scan._globalping_tls_body(
            "203.0.113.9", 443, "www.example.com", 3)
        self.assertEqual(body["type"], "http")
        self.assertEqual(body["measurementOptions"]["protocol"], "HTTPS")
        self.assertEqual(
            body["measurementOptions"]["request"]["host"],
            "www.example.com")
        self.assertNotIn("limit", body)
        parsed = run_scan.parse_globalping_tls_result({
            "status": "finished", "results": [
                {"result": {"status": "finished",
                            "timings": {"tls": 120}}},
                {"result": {"status": "finished", "statusCode": 404}},
                {"result": {"status": "finished", "timings": {}}}]})
        self.assertEqual(parsed, {"ok": 2, "tested": 3})

    def test_reality_tcp_capped_in_top10(self):
        reality = [make_result(f"reality-{i}", iran="home",
                               speed=100 - i) for i in range(10)]
        ws = []
        for i in range(10):
            r = make_result(f"ws-{i}", iran="home", speed=50 - i)
            r.config.protocol = "vless"
            r.config.params = {"security": "tls", "type": "ws",
                               "sni": "cdn.example.com",
                               "host": "cdn.example.com"}
            ws.append(r)
        for i, r in enumerate(reality + ws):
            r.exit_ip = f"198.51.100.{i + 1}"
            r.ip_asn = f"AS{65000 + i} Example"
        shown, _ = run_scan.select_top(reality + ws, limit=10)
        self.assertEqual(len(shown), 10)
        self.assertLessEqual(
            sum(1 for r in shown if run_scan.is_reality_tcp(r)),
            run_scan.TOP_MAX_REALITY_TCP)

    def test_domain_tcp_tls_pattern_scores_above_reality_ip(self):
        good = make_result("domain-tls", iran="home", speed=10,
                           host="node.example.net")
        good.config.params = {
            "security": "tls", "type": "tcp",
            "sni": "node.example.net",
            "alpn": "h2,http/1.1"}
        reality = make_result("reality-ip", iran="home", speed=100,
                              host="203.0.113.20")
        reality.config.params = {
            "security": "reality", "type": "tcp",
            "sni": "www.example.com", "flow": "xtls-rprx-vision",
            "fp": "chrome"}
        self.assertTrue(run_scan.is_domain_tcp_tls(good.config))
        self.assertEqual(run_scan.config_pattern_class(good.config),
                         "plain_domain_sni")
        self.assertGreater(
            run_scan.iran_reachability_score(good.config),
            run_scan.iran_reachability_score(reality.config) + 100)
        ranked = run_scan.sort_usable([reality, good])
        self.assertEqual(ranked[0].config.name, "domain-tls")

    def test_finalist_pool_reserves_domain_tls(self):
        reality = []
        for i in range(100):
            r = make_result(f"pool-reality-{i}", latency=10 + i,
                            host=f"203.0.113.{i + 1}",
                            source_id=f"big-{i % 5}",
                            source_label=f"big-{i % 5}")
            r.config.params = {
                "security": "reality", "type": "tcp",
                "sni": "www.example.com",
                "flow": "xtls-rprx-vision", "fp": "chrome"}
            reality.append(r)
        domain_tls = []
        for i in range(20):
            r = make_result(f"pool-domain-{i}", latency=900 + i,
                            host=f"node{i}.example.net",
                            source_id=f"small-{i}",
                            source_label=f"small-{i}")
            r.config.params = {
                "security": "tls", "type": "tcp",
                "sni": f"node{i}.example.net",
                "alpn": "h2,http/1.1"}
            domain_tls.append(r)
        finalists = run_scan.select_finalists(
            reality + domain_tls, cap=40)
        classes = [run_scan.config_pattern_class(r.config)
                   for r in finalists]
        self.assertEqual(len(finalists), 40)
        self.assertGreaterEqual(classes.count("plain_domain_sni"), 18)
        self.assertLessEqual(classes.count("reality_tcp"), 22)

    def test_globalping_body_has_no_conflicting_global_limit(self):
        body = run_scan._globalping_body("example.com", 443, 2)
        self.assertNotIn("limit", body)
        self.assertEqual(body["locations"],
                         [{"country": "IR", "limit": 2,
                           "tags": ["eyeball-network"]}])
        self.assertEqual(body["measurementOptions"]["protocol"], "TCP")

    def test_check_host_limit_exceeded_is_rate_limited(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"error":"limit_exceeded"}'
        with self.assertRaises(run_scan.IranRateLimited):
            run_scan._check_host_get_json(
                "/check-tcp?host=x:443", lambda *a, **k: Resp(), 5)

    def test_schedule_guard_dedupes_recent_current_version(self):
        import datetime as dt
        now = dt.datetime(2026, 12, 26, 12, 0,
                          tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "latest_top10.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"generated_at": "2026-12-26T11:30:00+00:00",
                           "scan_version": run_scan.SCAN_VERSION}, fh)
            self.assertTrue(run_scan.schedule_guard_skip(path, 50, now))
            # Version change always runs (fresh catalog for new
            # behaviour), even right after a scan.
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"generated_at": "2026-12-26T11:30:00+00:00",
                           "scan_version": "old"}, fh)
            self.assertFalse(run_scan.schedule_guard_skip(path, 50, now))
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"generated_at": "2026-12-26T09:30:00+00:00",
                           "scan_version": "old"}, fh)
            self.assertFalse(run_scan.schedule_guard_skip(path, 50, now))
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"generated_at": "2026-12-25T10:00:00+00:00",
                           "scan_version": run_scan.SCAN_VERSION}, fh)
            self.assertFalse(run_scan.schedule_guard_skip(path, 50, now))

    def test_hourly_message_shows_stage_counts(self):
        top10 = [make_plain(f"cfg-{i}", iran="home", speed=10-i)
                 for i in range(3)]
        message = run_scan.build_telegram_message(
            {"raw_fetched_sources": 1000, "deduped_count": 800,
             "duplicates_removed": 200, "foreign_tested": 700,
             "foreign_passed": 100, "speed_tested": 100,
             "speed_passed": 60, "working": 100},
            top10, when="2026-12-25 22:00")
        self.assertIn("همه کانفیگ‌ها: 1000", message)
        self.assertIn("بعد حذف تکراری: 800", message)
        self.assertNotIn("زنده تست‌شده", message)
        self.assertNotIn("تست سرعت", message)
        self.assertNotIn("vless://", message)
        empty = run_scan.build_telegram_message({}, [])
        self.assertEqual(
            empty, "✅ اسکن انجام شد\nهمه کانفیگ‌ها: 0\n")

    def test_plain_tcp_tls_ip_no_sni_beats_ws_and_reality(self):
        plain = make_result("plain-ip", iran="home", speed=5,
                            host="203.0.113.30")
        plain.config.port = 15230
        plain.config.params = {"security": "tls", "type": "tcp"}
        ws = make_result("ws-tls", iran="home", speed=90,
                         host="cdn.example.com")
        ws.config.params = {"security": "tls", "type": "ws",
                            "sni": "cdn.example.com",
                            "host": "cdn.example.com", "fp": "chrome"}
        reality = make_result("reality2", iran="home", speed=90,
                              host="203.0.113.31")
        reality.config.params = {"security": "reality", "type": "tcp",
                                 "sni": "www.example.com",
                                 "flow": "xtls-rprx-vision"}
        self.assertTrue(run_scan.is_plain_tcp_tls(plain.config))
        self.assertEqual(run_scan.config_pattern_class(plain.config),
                         "plain_ip_no_sni")
        self.assertGreater(run_scan.iran_reachability_score(plain.config),
                           run_scan.iran_reachability_score(ws.config) + 40)
        ranked = run_scan.sort_usable([ws, reality, plain])
        self.assertEqual(ranked[0].config.name, "plain-ip")

    def test_plain_ip_no_sni_outbound_sends_no_sni(self):
        # Regression: the tunnel tester used server_name=<IP> with
        # strict cert verification for bare-IP no-SNI plain configs,
        # so almost all of them failed the tunnel test even though
        # that shape is proven working on the user's ISP.
        for link in (
                "vless://00000000-0000-0000-0000-000000000000"
                "@203.0.113.30:15230?security=tls&type=tcp#plain-ip",
                "trojan://secret@203.0.113.31:8443?type=tcp#plain-ip"):
            cfg = core.parse_config(link)
            self.assertIsNotNone(cfg)
            self.assertTrue(run_scan.is_plain_tcp_tls(cfg))
            tls = core.build_outbound(cfg)["tls"]
            self.assertEqual(tls["server_name"], "")
            self.assertTrue(tls["insecure"])
        # Explicit matching SNI keeps name + verification.
        cfg = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000"
            "@cdn.example.com:443?security=tls&type=tcp"
            "&sni=cdn.example.com&fp=chrome#plain-domain")
        tls = core.build_outbound(cfg)["tls"]
        self.assertEqual(tls["server_name"], "cdn.example.com")
        self.assertFalse(tls["insecure"])
        # insecure=1 spelling is honoured too.
        cfg = core.parse_config(
            "trojan://secret@cdn.example.com:443?type=tcp"
            "&sni=cdn.example.com&insecure=1#trojan-insecure")
        self.assertTrue(core.build_outbound(cfg)["tls"]["insecure"])

    def test_top_diversity_caps_ws_when_plain_exists(self):
        items = []
        for i in range(10):
            r = make_result(f"cap-ws-{i}", iran="home", speed=90 - i,
                            host=f"cdn{i}.example.com")
            r.config.params = {"security": "tls", "type": "ws",
                               "sni": f"cdn{i}.example.com",
                               "host": f"cdn{i}.example.com"}
            items.append(r)
        for i in range(10):
            r = make_result(f"cap-plain-{i}", iran="home", speed=20 - i,
                            host=f"203.0.113.{50 + i}")
            r.config.port = 8443 + i
            r.config.params = {"security": "tls", "type": "tcp"}
            items.append(r)
        for i, r in enumerate(items):
            r.exit_ip = f"198.51.100.{i + 1}"
            r.ip_asn = f"AS{65100 + i} Example"
        shown, _ = run_scan.select_top(items, limit=10)
        self.assertEqual(len(shown), 10)
        ws_count = sum(1 for r in shown
                       if run_scan.config_transport(r.config) == "ws")
        self.assertLessEqual(ws_count, run_scan.TOP_MAX_WS)
        plain_count = sum(1 for r in shown
                          if run_scan.is_plain_tcp_tls(r.config))
        self.assertGreaterEqual(plain_count, 8)

    def test_non_plain_capped_at_two_in_qualified_list(self):
        plain = [make_plain(f"np-plain-{i}", iran="home",
                            speed=10 + i) for i in range(8)]
        junk = []
        for i in range(10):
            r = make_result(f"np-reality-{i}", iran="home",
                            speed=200 - i, host=f"198.51.100.{i+1}")
            junk.append(r)
            w = make_result(f"np-ws-{i}", iran="home", speed=190 - i,
                            host=f"ws{i}.example.com")
            w.config.params = {"security": "tls", "type": "ws",
                               "sni": f"ws{i}.example.com"}
            junk.append(w)
        for i, r in enumerate(plain + junk):
            r.exit_ip = f"192.0.2.{i + 1}"
            r.ip_asn = f"AS{65200 + i} Example"
        shown, _h, mode, _c = run_scan.select_strict_top(
            plain + junk, limit=10)
        self.assertEqual(mode, "qualified")
        self.assertEqual(len(shown), 10)
        non_plain = [r for r in shown
                     if run_scan.pattern_tier(r.config) >= 2]
        self.assertLessEqual(len(non_plain), 2)
        self.assertGreaterEqual(
            sum(1 for r in shown
                if run_scan.is_plain_tcp_tls(r.config)), 8)

    def test_plain_lookalikes_are_not_plain(self):
        cases = []
        ip_borrowed = make_plain("look-ip", domain=False,
                                 iran="home", speed=50)
        ip_borrowed.config.params["sni"] = "www.example.com"
        cases.append(ip_borrowed)
        domain_mismatch = make_plain("look-domain", iran="home",
                                     speed=50)
        domain_mismatch.config.params["sni"] = "www.other.example"
        cases.append(domain_mismatch)
        for r in cases:
            self.assertFalse(run_scan.is_plain_tcp_tls(r.config),
                             r.config.name)
            self.assertEqual(run_scan.pattern_tier(r.config), 2)

    def test_fp_chrome_and_any_port_plain_ranking(self):
        chrome = make_plain("fp-chrome", port=9443, fp="chrome",
                            iran="home", speed=10)
        plain443 = make_plain("fp-none", port=443, iran="home",
                              speed=10)
        ip_high = make_plain("ip-high", domain=False, port=15230,
                             iran="home", speed=10,
                             host="203.0.113.7")
        self.assertTrue(run_scan.is_plain_tcp_tls(chrome.config))
        self.assertTrue(run_scan.is_plain_tcp_tls(ip_high.config))
        self.assertGreater(
            run_scan.iran_reachability_score(chrome.config),
            run_scan.iran_reachability_score(plain443.config))
        ranked = run_scan.sort_usable([ip_high, plain443, chrome])
        # Domain/SNI tier beats IP tier; chrome beats no-fp in tier.
        self.assertEqual([r.config.name for r in ranked],
                         ["fp-chrome", "fp-none", "ip-high"])

    def test_tls_contradiction_and_evidence_ranking(self):
        bad_tls = make_plain("bad-tls", iran="home", speed=100)
        bad_tls.gp_ok, bad_tls.gp_tested = 5, 5
        bad_tls.tls_ok, bad_tls.tls_tested = 0, 3
        self.assertFalse(run_scan.is_strictly_qualified(bad_tls))
        strong = make_plain("strong-ev", iran="home", speed=5)
        strong.gp_ok, strong.gp_tested = 5, 5
        strong.tls_ok, strong.tls_tested = 3, 3
        weak = make_plain("weak-ev", iran="home", speed=100)
        weak.gp_ok, weak.gp_tested = 3, 5
        weak.tls_ok, weak.tls_tested = 0, 0
        ranked = run_scan.sort_usable([weak, strong])
        self.assertEqual(ranked[0].config.name, "strong-ev")

    def test_qualification_continues_for_plain_target(self):
        # First batches qualify only non-plain; scan must keep
        # batching until plain target met or budget ends.
        candidates = []
        for i in range(10):
            r = make_result(f"cont-reality-{i}", speed=20,
                            host=f"198.51.100.{i+1}")
            r.exit_ip = f"192.0.2.{i+1}"
            candidates.append(r)
        for i in range(20):
            r = make_plain(f"cont-plain-{i}", speed=-1,
                           latency=100 + i)
            r.speed_status = "unknown"
            r.exit_ip = f"192.0.2.{50+i}"
            candidates.append(r)
        probed = []

        def speed_fn(batch, retry=False):
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 15

        def gp_fn(batch):
            probed.extend(r.config.name for r in batch)
            for r in batch:
                r.gp_ok, r.gp_tested = 4, 5
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0,
                    "rate_limited": False}

        def iran_fn(batch):
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "nodes": 0,
                    "rate_limited": False}

        _t, stats = run_scan.qualify_candidates(
            candidates, speed_fn, iran_fn, gp_fn, target=10,
            plain_target=8, batch_size=10, probe_batch_size=10,
            iran_max=0, globalping_max=40, log_fn=lambda *_: None)
        self.assertGreaterEqual(stats["plain_qualified"], 8)
        self.assertTrue(any(n.startswith("cont-plain")
                            for n in probed))

    def test_source_success_learning_bonus(self):
        state = {"version": 1, "configs": {}, "source_stats": {}}
        shown = [make_plain("learn-1", iran="home", speed=10,
                            source_id="good-src",
                            source_label="good-src")]
        run_scan.update_state(state, shown, now_ts=1000)
        self.assertEqual(
            state["source_stats"]["good-src"]["shown_plain"], 1)
        cand = make_plain("learn-2", source_id="good-src",
                          source_label="good-src")
        other = make_plain("learn-3", source_id="new-src",
                           source_label="new-src")
        run_scan.annotate_source_success([cand, other], state)
        self.assertGreater(cand.source_success_bonus, 0)
        self.assertEqual(other.source_success_bonus, 0)

    def test_finalist_pool_plain_across_sources_dedup_hostport(self):
        items = []
        for src in range(41):
            r = make_plain(f"src{src}-plain", latency=500,
                           source_id=f"s{src}",
                           source_label=f"s{src}")
            items.append(r)
            dup = make_plain(f"src{src}-dup", latency=100,
                             source_id=f"s{src}",
                             source_label=f"s{src}",
                             host=f"src{src}-plain.example.com")
            items.append(dup)
        for i in range(100):
            items.append(make_result(
                f"fill-reality-{i}", latency=10,
                host=f"198.51.100.{i+1}", source_id="big",
                source_label="big"))
        pool = run_scan.select_finalists(items, cap=60)
        plain_sources = {r.config.source_id for r in pool
                         if run_scan.pattern_tier(r.config) < 2}
        self.assertEqual(len(plain_sources), 41)
        host_ports = [(r.config.host, r.config.port) for r in pool]
        self.assertEqual(len(host_ports), len(set(host_ports)))


    def test_by_country_strict_plain_cap_and_counts(self):
        items = []
        for i in range(12):
            r = make_plain(f"de-{i}", iran="home", speed=20 - i,
                           country="DE")
            r.exit_ip = f"192.0.2.{i+1}"; r.ip_asn = f"AS{65300+i} X"
            items.append(r)
        for i in range(5):
            r = make_result(f"de-reality-{i}", iran="home",
                            speed=100 - i, country="DE",
                            host=f"198.51.100.{i+1}")
            r.exit_ip = f"192.0.2.{50+i}"; r.ip_asn = f"AS{65400+i} X"
            items.append(r)
        weak = make_plain("us-weak", iran="unknown", speed=99,
                          country="US")
        items.append(weak)
        payload = run_scan.build_latest_by_country_payload(
            items, generated_at="2026-12-26T00:00:00+00:00")
        self.assertEqual(payload["counts"]["DE"], 17)  # ALL alive
        self.assertEqual(payload["counts"]["US"], 1)
        de_items = payload["countries"]["DE"]["items"]
        self.assertTrue(all(i["alive"] for i in de_items))
        self.assertEqual(payload["countries"]["DE"]["name_fa"], "آلمان")

    def test_write_latest_by_country_file(self):
        top = [make_plain("w-de", iran="home", speed=10, country="DE")]
        with tempfile.TemporaryDirectory() as tmp:
            payload = run_scan.write_latest_top10(
                top, [tmp], generated_at="2026-12-26T00:00:00+00:00",
                qualified_pool=top)
            with open(os.path.join(tmp, "latest_by_country.json"),
                      encoding="utf-8") as fh:
                by_country = json.load(fh)
        self.assertEqual(by_country["counts"]["DE"], 1)
        self.assertEqual(payload["country_counts"]["DE"], 1)


class AliveTopPlainFirstTests(unittest.TestCase):
    def test_plain_beats_deep_tested_ss_but_not_when_proven_bad(self):
        ss_fast = make_result("ss-fast", speed=140, protocol="ss")
        ss_fast.config.params = {"type": "tcp"}
        ss_fast.youtube_ok = True
        ss_fast.sustained_mbps = 140
        ss_fast.usability_status = "ok"
        plain = make_plain("plain-slow", speed=10)
        bad_plain = make_plain("plain-bad", speed=1)
        bad_plain.youtube_ok = False
        bad_plain.sustained_mbps = 1
        bad_plain.usability_status = "ok"
        top, _hidden, mode, _n = run_scan.select_alive_top(
            [ss_fast, bad_plain, plain], limit=3)
        self.assertEqual(mode, "alive")
        self.assertEqual([r.config.name for r in top],
                         ["plain-slow", "ss-fast", "plain-bad"])


class SpeedPoolTests(unittest.TestCase):
    def test_speed_pool_qualified_plain_telegram_first(self):
        plain_tg = make_plain("plain-tg", iran="home", speed=5,
                              source_label="TG:SomeChannel")
        plain_fast = make_plain("plain-fast", speed=50)
        reality_fast = make_result("reality-fast", speed=100)
        slow = make_plain("slow", speed=0.1)
        pool = run_scan.select_speed_pool(
            [reality_fast, slow, plain_fast, plain_tg], limit=10)
        names = [r.config.name for r in pool]
        self.assertEqual(names[0], "plain-tg")  # qualified first
        self.assertLess(names.index("plain-fast"),
                        names.index("reality-fast"))
        payload = run_scan.build_latest_speed_pool_payload(
            [reality_fast, plain_fast, plain_tg])
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["qualified_count"], 3)
        self.assertEqual(payload["telegram_count"], 1)
        self.assertTrue(all(i["id"] for i in payload["items"]))
        self.assertTrue(payload["items"][0]["alive"])

    def test_speed_pool_telegram_quota_and_limit(self):
        items = [make_plain("tg%d" % i, speed=1 + i,
                            source_label="TG:Chan%d" % i)
                 for i in range(10)]
        items += [make_plain("web%d" % i, speed=100 - i)
                  for i in range(10)]
        pool = run_scan.select_speed_pool(items, limit=10)
        self.assertEqual(len(pool), 10)
        tg = [r for r in pool
              if r.config.source_label.startswith("TG:")]
        self.assertGreaterEqual(len(tg), 4)

    def test_write_latest_embeds_speed_pool(self):
        plain = make_plain("embed", iran="home", speed=9)
        with tempfile.TemporaryDirectory() as td:
            payload = run_scan.write_latest_top10(
                [plain], [td], speed_pool_results=[plain])
            self.assertEqual(payload["speed_pool_count"], 1)
            self.assertEqual(len(payload["speed_pool"]), 1)
            self.assertTrue(os.path.isfile(
                os.path.join(td, "latest_speed_pool.json")))

class RollingPoolTests(unittest.TestCase):
    def test_pool_merge_expiry_and_evidence_stamp(self):
        now = 1_800_000_000.0
        plain = make_plain("pool-plain", iran="home", speed=30)
        state = {"version": 1, "configs": {}, "pool": [
            {"raw": "vless://old@old.example.com:443?security=tls&type=tcp&sni=old.example.com#old",
             "last_qualified": now - 100 * 3600, "tier": 0}]}
        pool = run_scan.update_pool(state, [plain], now_ts=now)
        self.assertEqual(len(pool), 1)  # expired dropped, new merged
        tagged = run_scan.pool_tagged_links(state, now_ts=now + 3600)
        self.assertEqual(len(tagged), 1)
        self.assertEqual(tagged[0][2], -1)
        fresh = make_plain("pool-plain", iran="unknown", speed=1)
        fresh.config.raw = plain.config.raw
        stamped = run_scan.stamp_pool_evidence([fresh], state, now_ts=now + 3600)
        self.assertEqual(stamped, 1)
        self.assertTrue(fresh.pool_member)
        self.assertTrue(run_scan.has_strong_iran_evidence(fresh))

    def test_tier2_fills_top10_when_plain_scarce(self):
        items = [make_plain("only-plain", iran="home", speed=10)]
        for i in range(12):
            r = make_result(f"ss-{i}", iran="home", speed=50 - i,
                            host=f"198.51.100.{i+1}")
            r.config.protocol = "ss"; r.config.port = 443
            r.config.params = {}
            r.exit_ip = f"192.0.2.{i+1}"; r.ip_asn = f"AS{65500+i} X"
            items.append(r)
        shown, _h, mode, _c = run_scan.select_strict_top(items, limit=10)
        self.assertEqual(mode, "qualified")
        self.assertEqual(len(shown), 10)
        self.assertTrue(run_scan.is_plain_tcp_tls(shown[0].config))


class QuantityFixTests(unittest.TestCase):
    def test_vmess_tcp_tls_domain_sni_is_plain(self):
        r = make_plain("vmess-plain", iran="home", speed=50)
        r.config.protocol = "vmess"
        self.assertTrue(run_scan.is_plain_tcp_tls(r.config))

    def test_vmess_plain_ranks_below_vless_trojan_plain(self):
        # 2026-12-27: VMess flooded the alive plain pool (461/480)
        # while only plain VLESS/Trojan are proven on the user's
        # ISP, so VMess plain orders half a tier below them but
        # stays plain (tier < 2) and above tier-2 lookalikes.
        vless = make_plain("vless-plain", iran="home", speed=50)
        trojan = make_plain("trojan-plain", iran="home", speed=50)
        trojan.config.protocol = "trojan"
        vmess = make_plain("vmess-plain", iran="home", speed=50)
        vmess.config.protocol = "vmess"
        for r in (vless, trojan, vmess):
            self.assertEqual(run_scan.pattern_tier(r.config), 0)
        self.assertEqual(run_scan.pattern_rank(vless.config), 0)
        self.assertEqual(run_scan.pattern_rank(trojan.config), 0)
        self.assertEqual(run_scan.pattern_rank(vmess.config), 0.5)
        self.assertLess(run_scan.iran_reachability_score(vmess.config),
                        run_scan.iran_reachability_score(vless.config))
        ordered = run_scan.order_finalists([vmess, trojan, vless])
        self.assertEqual(ordered[-1].config.protocol, "vmess")

    def test_probe_batch_no_empty_loop(self):
        # Weak GP evidence (1/3) may be corroborated by check-host;
        # the no-progress guard stops empty-batch spinning.
        pool = [make_plain(f"p-{i}", iran="unknown", speed=10)
                for i in range(5)]
        for r in pool:
            r.gp_ok, r.gp_tested = 1, 3
            r.speed_status = "ok"; r.speed_mbps = 10
        batch = run_scan._select_probe_batch(
            pool, set(), {(r.config.host.lower(), r.config.port)
                          for r in pool},
            dc_budget=20, gp_budget=0, limit=15)
        self.assertEqual(len(batch), 5)


class CheckHostOneTests(unittest.TestCase):
    def _measurement(self):
        def entry(country, tags, rcv):
            return {"probe": {"country": country, "tags": tags},
                    "result": {"status": "finished",
                               "stats": {"rcv": rcv, "total": 2}}}
        return {"status": "finished", "results": [
            entry("IR", ["eyeball-network"], 2),
            entry("IR", ["datacenter-network"], 2),
            entry("IR", ["datacenter-network"], 0),
            entry("IR", ["eyeball-network"], 1),
            entry("DE", ["eyeball-network"], 2)]}

    def test_parse_counts_only_iran_probes(self):
        out = run_scan.parse_checkhost_one_result(self._measurement())
        self.assertEqual(out, {"ok": 3, "tested": 4,
                               "eyeball_ok": 2, "eyeball_tested": 2})

    def test_majority_rescues_weak_globalping_but_not_all_fail(self):
        weak = make_plain("cho-weak", speed=10)
        weak.gp_ok, weak.gp_tested = 1, 3
        weak.cho_ok, weak.cho_tested = 3, 5
        self.assertTrue(run_scan.has_strong_iran_evidence(weak))
        self.assertTrue(run_scan.is_strictly_qualified(weak))
        failed = make_plain("cho-fail", speed=10)
        failed.gp_ok, failed.gp_tested = 0, 3
        failed.cho_ok, failed.cho_tested = 4, 5
        self.assertFalse(run_scan.has_strong_iran_evidence(failed))

    def test_annotate_stamps_and_stops_on_429(self):
        import io
        import urllib.error
        res = make_plain("cho-live", speed=10)
        calls = []

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        def opener(req, timeout=None):
            calls.append(req.full_url)
            if req.get_method() == "POST":
                return Resp(json.dumps({"id": "m1"}).encode())
            return Resp(json.dumps(self._measurement()).encode())

        stats = run_scan.annotate_checkhost_one_reachability(
            [res], [res], opener=opener, sleep_fn=lambda s: None,
            log_fn=lambda m: None)
        self.assertEqual(stats["checked"], 1)
        self.assertEqual((res.cho_ok, res.cho_tested), (3, 4))
        self.assertEqual(res.cho_eyeball_ok, 2)

        def limited(req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 429, "limited", {}, None)

        stats = run_scan.annotate_checkhost_one_reachability(
            [res], [res], opener=limited, sleep_fn=lambda s: None,
            log_fn=lambda m: None)
        self.assertTrue(stats["rate_limited"])


class FullCoverageTests(unittest.TestCase):
    def test_caps_cover_all_alive_and_plain_first(self):
        self.assertGreaterEqual(run_scan.STAGE1_CAP, 10000)
        self.assertGreaterEqual(run_scan.TUNNEL_WORKERS, 80)
        self.assertLessEqual(run_scan.DEADLINE_SECONDS, 22 * 60)
        plain = make_plain("plain-0", iran="home")
        other = make_result("other-0", latency=1)
        selected = run_scan.select_stage1([other, plain], cap=10,
                                          iran_reserve=0)
        self.assertEqual(len(selected), 2)
        self.assertIs(selected[0], plain)


class PipelineOrderTests(unittest.TestCase):
    def test_foreign_speed_before_iran_ping(self):
        # میلاد order: foreign ping (tunnel, already done) ->
        # foreign speed -> Iran ping last, speed-passing only.
        cands = []
        for i in range(6):
            r = make_plain(f"ord-{i}", speed=-1, latency=50 + i)
            r.speed_status = "unknown"
            r.exit_ip = f"198.51.100.{i + 1}"
            cands.append(r)
        events = []

        def speed_fn(batch, retry=False):
            events.append(("speed", [r.config.name for r in batch]))
            for r in batch:
                ok = int(r.config.name.split("-")[1]) % 2 == 0
                r.speed_status = "ok" if ok else "failed"
                r.speed_mbps = 10 if ok else -1

        def gp_fn(batch):
            events.append(("iran", [r.config.name for r in batch]))
            assert all(r.speed_status == "ok" for r in batch)
            for r in batch:
                r.gp_ok, r.gp_tested = 3, 3
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0,
                    "rate_limited": False}

        def iran_fn(batch):
            raise AssertionError("gp evidence enough")

        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, iran_fn, gp_fn, target=3,
            log_fn=lambda *_: None)
        self.assertEqual(events[0][0], "speed")
        self.assertTrue(all(e[0] == "speed" or
                            events.index(e) > 0 for e in events))
        self.assertEqual(stats["qualified"], 3)
        self.assertEqual(stats["iran_probed"], 3)
        self.assertGreaterEqual(stats["speed_tested"], 3)


class ExactPipelineTests(unittest.TestCase):
    def test_speed_all_then_iran_only_top100(self):
        cands = []
        for i in range(150):
            r = make_plain(f"exact-{i}", speed=-1, latency=50 + i,
                           host=f"h{i}.example.com")
            r.speed_status = "unknown"
            r.exit_ip = f"198.51.{i // 250}.{i % 250 + 1}"
            cands.append(r)
        speed_seen, iran_seen = [], []
        def speed_fn(batch, retry=False):
            if not retry:
                speed_seen.extend(r.config.name for r in batch)
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 10
        def gp_fn(batch):
            iran_seen.extend(r.config.name for r in batch)
            for r in batch:
                r.gp_ok, r.gp_tested = 3, 3
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0,
                    "rate_limited": False}
        def iran_fn(batch):
            for r in batch:
                r.iran_ok, r.iran_tested = 3, 3
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0, "nodes": 3,
                    "rate_limited": False}
        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, iran_fn, gp_fn, target=10,
            batch_size=60, probe_batch_size=15,
            iran_max=100, globalping_max=100,
            log_fn=lambda *_: None)
        self.assertEqual(len(speed_seen), 150)
        self.assertEqual(stats["speed_tested"], 150)
        self.assertEqual(stats["speed_passed"], 150)
        self.assertEqual(stats["iran_top100_selected"], 150)
        self.assertLessEqual(len(set(iran_seen)), 150)
        self.assertGreaterEqual(stats["iran_top100_tested"], 15)
        self.assertGreaterEqual(stats["iran_passed"], 15)


class UsabilityQualityTests(unittest.TestCase):
    def test_quality_band_youtube_and_sustained(self):
        good = make_plain("good", speed=20)
        good.sustained_mbps = 8; good.youtube_ok = True
        good.usability_status = "ok"
        slow = make_plain("slow", speed=20)
        slow.sustained_mbps = 0.5; slow.youtube_ok = False
        slow.usability_status = "ok"
        self.assertEqual(run_scan.quality_band(good), 0)
        self.assertEqual(run_scan.quality_band(slow), 3)
        self.assertEqual(run_scan.effective_speed(slow), 0.5)

    def test_deep_phase_before_iran_and_stats(self):
        cands = []
        for i in range(6):
            r = make_plain(f"deep-{i}", speed=-1, host=f"d{i}.example.com")
            r.speed_status = "unknown"; cands.append(r)
        events = []
        def speed_fn(batch, retry=False):
            events.append("speed")
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 10
        def usability_fn(batch):
            events.append("deep")
            for r in batch:
                r.sustained_mbps = 6; r.youtube_ok = True
                r.usability_status = "ok"; r.speed_mbps = 6
        def gp_fn(batch):
            events.append("iran")
            for r in batch:
                r.gp_ok, r.gp_tested = 2, 2
            return {"checked": len(batch), "reachable": len(batch),
                    "unreachable": 0, "unknown": 0, "rate_limited": False}
        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, lambda b: (_ for _ in ()).throw(
                AssertionError("dc not needed")), gp_fn,
            usability_fn=usability_fn, target=3,
            log_fn=lambda *_: None)
        self.assertLess(events.index("deep"), events.index("iran"))
        self.assertEqual(stats["deep_youtube_ok"], 6)
        self.assertEqual(stats["deep_ge5"], 6)

    def test_probe_loop_no_progress_breaks(self):
        cands = []
        for i in range(4):
            r = make_plain(f"loop-{i}", speed=10, host=f"l{i}.example.com")
            cands.append(r)
        calls = []
        def gp_fn(batch):
            calls.append(len(batch))
            return {"checked": 0, "reachable": 0, "unreachable": 0,
                    "unknown": len(batch), "rate_limited": True}
        _t, stats = run_scan.qualify_candidates(
            cands, lambda b, retry=False: None,
            lambda b: {"checked": 0, "reachable": 0, "unreachable": 0,
                       "unknown": len(b), "nodes": 0,
                       "rate_limited": True},
            gp_fn, cho_fn=lambda b: {"checked": 0, "reachable": 0,
                                     "unreachable": 0,
                                     "unknown": len(b),
                                     "rate_limited": True},
            target=3, log_fn=lambda *_: None)
        self.assertLess(stats["probe_batches"], 5)


class StrongFreshTests(unittest.TestCase):
    def test_top10_requires_corroboration_and_fresh_first(self):
        weak = make_plain("weak22", iran="home", speed=50)
        weak.gp_ok, weak.gp_tested = 2, 2
        weak.tls_ok, weak.tls_tested = 0, 0
        self.assertFalse(run_scan.has_top10_evidence(weak))
        fresh = make_plain("fresh", iran="home", speed=5)
        prev = make_plain("prev", iran="home", speed=50)
        prev.is_previous = True
        shown, _h, mode, count = run_scan.select_strict_top(
            [weak, prev, fresh], limit=10)
        self.assertEqual([r.config.name for r in shown], ["fresh", "prev"])
        self.assertEqual(count, 3)

    def test_server_credential_hash_ignores_name(self):
        a = make_plain("a", iran="home", speed=5, host="x.example.com")
        b = make_plain("b", iran="home", speed=5, host="x.example.com")
        self.assertEqual(run_scan.server_credential_hash(a),
                         run_scan.server_credential_hash(b))
        state = {"shown_history": [
            {"hash": run_scan.server_credential_hash(a),
             "ts": 1000.0}], "configs": {}}
        run_scan.annotate_previous([b], state, now_ts=2000.0)
        self.assertTrue(b.is_previous)


class RuntimeBudgetTests(unittest.TestCase):
    def test_total_budget_8_to_12_minutes(self):
        self.assertLessEqual(run_scan.DEADLINE_SECONDS, 14 * 60)
        self.assertLessEqual(run_scan.STAGE1_DEADLINE_SECONDS, 10 * 60)
        self.assertLessEqual(run_scan.FETCH_DEADLINE_SECONDS, 180)
        # Expanded, time-boxed speed/deep pools (see stage
        # budget test): caps alone do not set duration.
        self.assertLessEqual(run_scan.SPEED_PHASE_MAX, 600)
        self.assertLessEqual(run_scan.DEEP_TEST_MAX, 200)
        self.assertGreaterEqual(run_scan.DEEP_TEST_MAX, 150)
        self.assertGreaterEqual(run_scan.SPEED_MAX_BYTES,
                                1024 * 1024)
        self.assertGreaterEqual(run_scan.DEEP_TEST_BYTES,
                                8 * 1024 * 1024)
        self.assertGreaterEqual(run_scan.STAGE1_CAP, 10000)


class AllCatalogTests(unittest.TestCase):
    def test_rir_parse_and_lookup(self):
        text = ("apnic|DE|ipv4|203.0.113.0|256|20200101|assigned\n"
                "apnic|US|ipv4|198.51.100.0|256|20200101|assigned\n"
                "apnic|ZZ|ipv4|192.0.2.0|256|20200101|assigned\n")
        idx = run_scan.IpCountryIndex(run_scan.parse_rir_delegated(text))
        self.assertEqual(idx.lookup("203.0.113.9"), "DE")
        self.assertEqual(idx.lookup("198.51.100.9"), "US")
        self.assertEqual(idx.lookup("192.0.2.9"), "")

    def test_catalog_all_configs_alive_first(self):
        alive = make_result("alive", country="FI", host="203.0.113.9")
        dead_cfg = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000001@"
            "198.51.100.7:443?security=tls&type=ws#dead")
        dead_cfg.source_priority = 3
        configs = [dead_cfg, alive.config]
        geo = {id(dead_cfg): "US", id(alive.config): "DE"}
        payload = run_scan.build_all_catalog_payload(
            configs, {id(alive.config): alive}, geo)
        self.assertEqual(payload["total"], 2)
        self.assertEqual(payload["alive_total"], 1)
        # Exit country wins for alive; server geo for untested.
        self.assertEqual(payload["counts"], {"US": 1, "FI": 1})
        self.assertEqual(payload["countries"]["FI"]["flags"], "2")
        self.assertEqual(payload["countries"]["US"]["flags"], "0")
        self.assertEqual(payload["type_counts"].get("ws"), 1)


class AuditRegressionTests(unittest.TestCase):
    """2026-12-26 deep-QA regressions (synthetic data only)."""

    def _vmess(self, **over):
        data = {"v": "2", "ps": "x", "add": "cdn.example.com",
                "port": "443",
                "id": "00000000-0000-0000-0000-000000000000",
                "aid": "0", "scy": "auto", "net": "tcp",
                "type": "none", "host": "", "path": "",
                "tls": "tls", "sni": "cdn.example.com"}
        data.update(over)
        return core.parse_config(
            "vmess://" + base64.b64encode(
                json.dumps(data).encode()).decode())

    def test_real_vmess_transport_and_plain(self):
        plain = self._vmess()
        self.assertEqual(run_scan.config_transport(plain), "tcp")
        self.assertTrue(run_scan.is_plain_tcp_tls(plain))
        self.assertEqual(run_scan.config_type_key(plain), "plain")
        ws = self._vmess(net="ws")
        self.assertEqual(run_scan.config_transport(ws), "ws")
        self.assertEqual(run_scan.config_type_key(ws), "ws")
        self.assertEqual(run_scan.pattern_tier(ws), 3)
        camouflaged = self._vmess(type="http")
        self.assertEqual(run_scan.config_transport(camouflaged), "http")
        self.assertFalse(run_scan.is_plain_tcp_tls(camouflaged))
        # VMess host is the SNI fallback: borrowed host on a bare
        # IP is not IP/no-SNI plain; matching host is plain.
        borrowed = self._vmess(add="203.0.113.9",
                               host="borrowed.example.com", sni="")
        self.assertFalse(run_scan.is_plain_tcp_tls(borrowed))
        host_sni = self._vmess(sni="", host="cdn.example.com")
        self.assertTrue(run_scan.is_plain_tcp_tls(host_sni))

    def test_raw_header_type_and_trojan_peer_plain(self):
        raw = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000@"
            "cdn.example.com:443?security=tls&type=raw"
            "&sni=cdn.example.com#x")
        self.assertTrue(run_scan.is_plain_tcp_tls(raw))
        self.assertEqual(run_scan.config_type_key(raw), "plain")
        header = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000@"
            "cdn.example.com:443?security=tls&type=tcp"
            "&headerType=http&sni=cdn.example.com#x")
        self.assertFalse(run_scan.is_plain_tcp_tls(header))
        trojan = core.parse_config(
            "trojan://pw@cdn.example.com:443?security=tls&type=tcp"
            "&peer=cdn.example.com#x")
        self.assertTrue(run_scan.is_plain_tcp_tls(trojan))

    def test_dedupe_keeps_plain_copy_of_endpoint(self):
        plain = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000@"
            "cdn.example.com:443?security=tls&type=tcp"
            "&sni=cdn.example.com#plain")
        ws = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000@"
            "cdn.example.com:443?security=reality&type=ws"
            "&sni=other.example.com&host=other.example.com"
            "&path=%2F&pbk=abc&flow=xtls-rprx-vision&fp=chrome#ws")
        for ordered in ([plain, ws], [ws, plain]):
            out = core.dedup_configs(list(ordered))
            self.assertEqual(len(out), 1)
            self.assertTrue(run_scan.is_plain_tcp_tls(out[0]))

    def test_dedupe_uuid_case_and_trailing_dot(self):
        a = core.parse_config(
            "vless://AAAAAAAA-0000-0000-0000-000000000000@"
            "CDN.example.com.:443?security=tls&type=tcp"
            "&sni=CDN.example.com#x")
        b = core.parse_config(
            "vless://aaaaaaaa-0000-0000-0000-000000000000@"
            "cdn.example.com:443?security=tls&type=tcp"
            "&sni=cdn.example.com#y")
        self.assertEqual(len(core.dedup_configs([a, b])), 1)
        self.assertIsNone(core.parse_config(
            "vless://aaaaaaaa-0000-0000-0000-000000000000@"
            "cdn.example.com:99999?security=tls&type=tcp#x"))
        self.assertIsNone(core.parse_config(
            "vless://aaaaaaaa-0000-0000-0000-000000000000@"
            "[::1:443?security=tls&type=tcp#x"))

    def test_exit_ip_dedupe_plain_first(self):
        plain = make_plain("exit-plain", speed=5)
        reality = make_result("exit-reality", speed=50)
        plain.exit_ip = reality.exit_ip = "192.0.2.9"
        plain.latency_ms, reality.latency_ms = 500, 50
        kept = core.dedup_by_exit_ip([plain, reality],
                                     prefer_first=True)
        self.assertEqual([r.config.name for r in kept], ["exit-plain"])
        kept = core.dedup_by_exit_ip([plain, reality])
        self.assertEqual([r.config.name for r in kept],
                         ["exit-reality"])

    def test_rir_nested_invalid_and_reserved(self):
        import ipaddress
        ranges = [(0, 10_000_000, "DE", 4)] + [
            (i * 1000, i * 1000 + 10, "US", 4) for i in range(1, 200)]
        idx = run_scan.IpCountryIndex(ranges)
        self.assertEqual(
            idx.lookup(str(ipaddress.ip_address(199500))), "DE")
        text = ("x|DE|ipv4|203.0.113.0|256|20200101|reserved\n"
                "x|DE|ipv6|2001:db8::|-5|20200101|assigned\n"
                "x|DE|ipv6|2001:db8::|129|20200101|assigned\n"
                "x|FR|ipv4|198.51.100.0|0|20200101|assigned\n"
                "x|GB|ipv4|192.0.2.0|256|20200101|assigned\n")
        parsed = run_scan.parse_rir_delegated(text)
        self.assertEqual([r[2] for r in parsed], ["GB"])

    def test_catalog_country_normalization_and_plain_first(self):
        alive = make_result("uk-alive", country="UK",
                            host="203.0.113.9")
        bad = make_result("bad-cc", country="123",
                          host="198.51.100.9")
        payload = run_scan.build_all_catalog_payload(
            [alive.config, bad.config],
            {id(alive.config): alive, id(bad.config): bad},
            {id(alive.config): "DE", id(bad.config): "FR"})
        self.assertEqual(payload["counts"], {"GB": 1, "FR": 1})
        plain = make_plain("cc-plain", speed=5, country="DE")
        reality = make_result("cc-reality", speed=100, country="DE",
                              host="198.51.100.20")
        by_country = run_scan.select_by_country([reality, plain])
        self.assertEqual(by_country["DE"][0].config.name, "cc-plain")

    def test_catalog_gate_total_alive_geo(self):
        prev = {"catalog_total": 1000, "catalog_alive_total": 200,
                "country_counts": {"DE": 900, "??": 100}}
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            prev, {"total": 0, "alive_total": 0, "counts": {}}))
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            prev, {"total": 1000, "alive_total": 10,
                   "counts": {"DE": 900, "??": 100}}))
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            prev, {"total": 1000, "alive_total": 200,
                   "counts": {"??": 1000}}))
        self.assertIsNone(run_scan.catalog_gate_reason(
            prev, {"total": 900, "alive_total": 150,
                   "counts": {"DE": 800, "??": 100}}))
        self.assertIsNone(run_scan.catalog_gate_reason({}, {}))

    def test_guard_naive_now_and_state_round_trip(self):
        import datetime as dt
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "latest_top10.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(
                    {"generated_at": "2026-12-26T11:30:00+00:00",
                     "scan_version": run_scan.SCAN_VERSION}, fh)
            self.assertTrue(run_scan.schedule_guard_skip(
                path, 50, dt.datetime(2026, 12, 26, 12, 0)))
            state_path = os.path.join(tmp, "state.json")
            with open(state_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {"configs": {"h": {"last_seen": "junk",
                                       "sent_count": "junk"}},
                     "geo_cache": {"a.example.com": "DE"},
                     "shown_history": [{"hash": "x", "ts": "junk"}],
                     "pool": [{"raw": "vless://x", 
                               "last_qualified": "junk"}]}, fh)
            state = run_scan.load_state(state_path)
            self.assertEqual(state["geo_cache"],
                             {"a.example.com": "DE"})
            self.assertEqual(len(state["shown_history"]), 1)
            # Corrupt numerics prune/mark instead of crashing.
            self.assertEqual(
                run_scan.prune_state(state, 1_800_000_000), 1)
            self.assertEqual(run_scan.prune_pool(
                state, now_ts=1_800_000_000), [])
            res = make_plain("corrupt-state")
            self.assertEqual(run_scan.annotate_previous(
                [res], state, now_ts=1_800_000_000), 0)

    def test_embedded_fallback_from_items(self):
        top = [make_plain("embed-de", iran="home", speed=10,
                          country="DE")]
        with tempfile.TemporaryDirectory() as tmp:
            payload = run_scan.write_latest_top10(
                top, [tmp], generated_at="2026-12-26T00:00:00+00:00",
                qualified_pool=top)
            with open(os.path.join(tmp, "latest_top10.txt"),
                      encoding="utf-8") as fh:
                txt = fh.read()
        self.assertEqual(payload["catalog_total"], 1)
        self.assertEqual(payload["catalog_alive_total"], 1)
        self.assertEqual(payload["embedded_total"], 1)
        self.assertIn("vless://", payload["countries"]["DE"]["links"])
        self.assertEqual(payload["countries"]["DE"]["flags"], "2")
        self.assertEqual(payload["countries"]["DE"]["types"], "0")
        self.assertIn("#CATALOG-GZIP-BEGIN count=1", txt)

    def test_parallel_deadline_and_error_paths(self):
        import time as _time
        started = _time.time()
        out = run_scan.parallel(
            [1], lambda _x: _time.sleep(0.6), workers=1,
            deadline=_time.time() + 0.15)
        self.assertEqual(out, [])
        self.assertLess(_time.time() - started, 0.45)
        with self.assertRaises(ValueError):
            run_scan.split_message("hello", limit=0)

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b"[]"

        with self.assertRaises(RuntimeError):
            run_scan.send_telegram(
                "hello", "TOKEN", "123",
                opener=lambda req, timeout=30: Resp())
        # check-host.one must not even create past its deadline.
        def forbidden(req, timeout=None):
            raise AssertionError("request past deadline")
        outcome = run_scan.checkhost_one_tcp(
            "cdn.example.com", 443, opener=forbidden,
            deadline=_time.time() - 1)
        self.assertEqual(outcome["error"], "deadline")

    def test_download_total_timeout_slow_drip(self):
        import time as _time

        class DripSocket:
            def __init__(self):
                self.calls = 0

            def settimeout(self, _timeout):
                pass

            def sendall(self, _data):
                pass

            def recv(self, _size):
                self.calls += 1
                if self.calls == 1:
                    return (b"HTTP/1.1 200 OK\r\n"
                            b"Content-Length: 4096\r\n\r\n" + b"x" * 10)
                _time.sleep(0.3)
                return b"x" * 10

            def close(self):
                pass

        with self.assertRaises(TimeoutError):
            core.http_download_via_socks(
                1080, "speed.example", "/__down?bytes=4096",
                use_tls=False, timeout=0.15, max_bytes=4096,
                _connect=lambda *_a, **_k: DripSocket())

    def test_export_country_cannot_escape_output_dir(self):
        res = make_plain("evil-cc", speed=5, country="../../evil")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            core.export_results([res], out)
            self.assertTrue(os.path.isfile(
                os.path.join(out, "By_Country", "UNKNOWN.txt")))
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "evil.txt")))

    def test_message_counts_include_pool_in_total(self):
        msg = run_scan.build_telegram_message(
            {"raw_fetched": 1200, "raw_fetched_sources": 1000,
             "deduped_count": 800, "duplicates_removed": 400}, [])
        self.assertIn("همه کانفیگ‌ها: 1200", msg)

    def test_catalog_alive_plain_fastest_first(self):
        slow = make_plain("cat-slow", speed=1, country="DE")
        fast = make_plain("cat-fast", speed=50, country="DE")
        payload = run_scan.build_all_catalog_payload(
            [slow.config, fast.config],
            {id(slow.config): slow, id(fast.config): fast},
            {id(slow.config): "DE", id(fast.config): "DE"})
        links = payload["countries"]["DE"]["links"].splitlines()
        self.assertIn("cat-fast.example.com", links[0])


class AuditRegression2Tests(unittest.TestCase):
    """2026-12-26 second audit pass (synthetic data only)."""

    U = "00000000-0000-0000-0000-000000000000"

    def test_dedupe_junk_params_cannot_beat_plain(self):
        junk = "&".join("j%d=x" % i for i in range(50))
        plain = core.parse_config(
            "vless://%s@cdn.example.com:443?security=tls&type=tcp"
            "&sni=cdn.example.com#plain" % self.U)
        ws = core.parse_config(
            "vless://%s@cdn.example.com:443?security=reality&type=ws"
            "&sni=o.example.com&host=o.example.com&path=%%2F&pbk=abc&%s#ws"
            % (self.U, junk))
        for ordered in ([plain, ws], [ws, plain]):
            out = core.dedup_configs(list(ordered))
            self.assertEqual(len(out), 1)
            self.assertTrue(run_scan.is_plain_tcp_tls(out[0]))
        # security=1 is plain TLS in run_scan; dedupe must agree.
        alias = core.parse_config(
            "vless://%s@cdn.example.com:443?security=1&type=tcp"
            "&sni=cdn.example.com#alias" % self.U)
        self.assertTrue(run_scan.is_plain_tcp_tls(alias))
        out = core.dedup_configs([ws, alias])
        self.assertTrue(run_scan.is_plain_tcp_tls(out[0]))

    def test_per_host_cap_keeps_plain_from_low_priority_source(self):
        tagged = []
        for i in range(3):
            tagged.append((
                "vless://00000000-0000-0000-0000-00000000000%d@"
                "same.example.com:443?security=reality&type=tcp"
                "&sni=o.example.com&pbk=abc#r%d" % (i, i),
                "TG:X", 0, "TG:X"))
        tagged.append((
            "vless://11111111-1111-1111-1111-111111111111@"
            "same.example.com:443?security=tls&type=tcp"
            "&sni=same.example.com#plain", "big", 5, "big"))
        out, _stats = run_scan.prepare_prioritized(
            tagged, max_per_host_port=3, log_fn=lambda _m: None)
        self.assertEqual(len(out), 3)
        self.assertTrue(any(run_scan.is_plain_tcp_tls(c) for c in out))

    def test_embedded_slice_reserves_reality_and_grpc(self):
        links, flags, types = [], "", ""
        for i in range(350):
            links.append("vless://%s@p%d.example.com:443"
                         "?security=tls&type=tcp#x" % (self.U, i))
            flags += "2"; types += "0"
        for i in range(50):
            links.append("vless://%s@r%d.example.com:443"
                         "?security=reality&type=tcp#x" % (self.U, i))
            flags += "0"; types += "1"
        for i in range(50):
            links.append("vless://%s@g%d.example.com:443"
                         "?security=tls&type=grpc#x" % (self.U, i))
            flags += "0"; types += "3"
        picked = run_scan.select_embedded_indices(links, flags, types)
        self.assertEqual(len(picked), 300)
        picked_types = [types[i] for i in picked]
        self.assertEqual(picked_types.count("1"), 30)   # Reality
        self.assertEqual(picked_types.count("3"), 30)   # gRPC
        self.assertEqual(picked_types.count("0"), 240)  # plain first
        # Plain-only country: reserve backfills, still a full slice.
        picked = run_scan.select_embedded_indices(
            links[:350], flags[:350], types[:350])
        self.assertEqual(len(picked), 300)
        # Blank interior line must not shift flags/types alignment.
        picked = run_scan.select_embedded_indices(
            ["a", "", "b"], "210", "013", cap=10)
        self.assertEqual(picked, [0, 2])

    def test_catalog_gate_old_shape_and_country_collapse(self):
        # Previous file predating catalog_total/alive fields.
        prev = {"country_counts": {"DE": 70000, "??": 7000},
                "countries": {"DE": {"count": 70000,
                                     "alive_count": 2000}}}
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            prev, {"total": 100, "alive_total": 10,
                   "counts": {"DE": 100}}))
        # 106 countries collapsing to 2 at the same total/geo.
        prev_counts = {"C%d" % i: 700 for i in range(106)}
        prev_counts["??"] = 7000
        prev = {"catalog_total": sum(prev_counts.values()),
                "catalog_alive_total": 2000,
                "country_counts": prev_counts}
        total = sum(prev_counts.values())
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            prev, {"total": total, "alive_total": 2000,
                   "counts": {"DE": total - 7000, "??": 7000}}))
        self.assertIsNone(run_scan.catalog_gate_reason(
            prev, {"total": total, "alive_total": 2000,
                   "counts": dict(prev_counts)}))
        # NaN/inf previous values neither crash nor disarm via %d.
        self.assertIsNone(run_scan.catalog_gate_reason(
            {"catalog_total": float("nan"),
             "catalog_alive_total": float("inf"),
             "country_counts": {}},
            {"total": 0, "alive_total": 0, "counts": {}}))
        # Missing new country counts = geo collapse.
        self.assertIsNotNone(run_scan.catalog_gate_reason(
            {"catalog_total": 77000, "catalog_alive_total": 2000,
             "country_counts": {"DE": 70000, "??": 7000}},
            {"total": 77000, "alive_total": 2000, "counts": {}}))

    def test_geo_deadline_keeps_completed_and_used_cache(self):
        import time as _time

        class FakeIndex:
            def lookup(self, ip):
                return "DE" if ip.startswith("203.") else ""

        def resolver(host, *_a, **_k):
            if host == "slow.example.com":
                _time.sleep(0.5)
            return [(2, 1, 6, "", ("203.0.113.1", 0))]

        slow = core.parse_config(
            "vless://%s@slow.example.com:443?security=tls&type=tcp#s"
            % self.U)
        fast = core.parse_config(
            "vless://%s@fast.example.com:443?security=tls&type=tcp#f"
            % self.U)
        state = {}
        geo = run_scan.classify_config_countries(
            [slow, fast], state=state,
            deadline=_time.time() + 0.15, index=FakeIndex(),
            resolver=resolver, log_fn=lambda _m: None)
        # Fast resolution completed before the deadline and is
        # kept even though the slow domain was submitted first.
        self.assertEqual(geo[id(fast)], "DE")
        self.assertEqual(geo[id(slow)], "")
        self.assertEqual(state["geo_cache"].get("fast.example.com"),
                         "DE")
        # A used cache entry survives the 30k cap.
        state = {"geo_cache": {
            "%s%d.example.com" % (chr(97 + i % 26), i): "DE"
            for i in range(30005)}}
        state["geo_cache"]["a0.example.com"] = "FR"
        used = core.parse_config(
            "vless://%s@a0.example.com:443?security=tls&type=tcp#x"
            % self.U)
        run_scan.classify_config_countries(
            [used], state=state, index=FakeIndex(),
            resolver=resolver, log_fn=lambda _m: None)
        self.assertEqual(len(state["geo_cache"]), 30000)
        self.assertEqual(state["geo_cache"]["a0.example.com"], "FR")
        # RIR fetch honours a passed deadline without calling out.
        def forbidden(url, timeout=None):
            raise AssertionError("fetch past deadline")
        index, count = run_scan.fetch_ip_country_index(
            opener=forbidden, deadline=_time.time() - 1)
        self.assertEqual(count, 0)
        self.assertEqual(index.lookup("203.0.113.1"), "")

    def test_corrupt_state_never_crashes_scan_stages(self):
        import time as _time
        plain = make_plain("corrupt2")
        # Pre-qualify stages (outside any try in main).
        run_scan.annotate_source_success(
            [plain], {"source_stats": {"unknown": "junk"}})
        run_scan.annotate_source_success(
            [plain],
            {"source_stats": {"unknown": {"shown_plain": "junk"}}})
        state = {"pool": [{"raw": plain.config.raw,
                           "last_qualified": _time.time(),
                           "evidence": {"gp_tested": "x"},
                           "speed_mbps": "junk",
                           "sustained_mbps": float("inf"),
                           "tier": "junk"}],
                 "evidence_cache": {"h:443": {"ts": "junk"}}}
        run_scan.stamp_pool_evidence([plain], state)
        self.assertNotEqual(plain.speed_mbps, float("inf"))
        run_scan.update_pool(state, [])
        self.assertIsInstance(state["pool"][0]["tier"], int)
        run_scan.update_evidence_cache(state, [])
        with self.assertRaises(TypeError):
            run_scan.annotate_state([], state=None)
        # update_state with corrupt counters/latency.
        state = {"configs": {run_scan.config_hash(plain): {
            "sent_count": "junk", "best_latency_ms": "junk",
            "first_seen": "junk"}}}
        run_scan.update_state(state, [plain])
        entry = state["configs"][run_scan.config_hash(plain)]
        self.assertEqual(entry["sent_count"], 1)
        # inf timestamps prune instead of living forever.
        state = {"configs": {"h": {"last_seen": float("inf")}}}
        self.assertEqual(
            run_scan.prune_state(state, 1_800_000_000), 1)

    def test_parallel_and_fetch_past_deadline_submit_nothing(self):
        import time as _time
        calls = []
        out = run_scan.parallel(
            [1, 2], lambda x: calls.append(x), workers=2,
            deadline=_time.time() - 1)
        self.assertEqual(out, [])
        _time.sleep(0.05)
        self.assertEqual(calls, [])
        tagged = run_scan.fetch_prioritized_links(
            collect_fn=lambda *a, **k: calls.append(1),
            log_fn=lambda _m: None, deadline=_time.time() - 1)
        self.assertEqual(tagged, [])
        self.assertEqual(calls, [])


class Sources126QaTests(unittest.TestCase):
    """2026-12-26 loop-repeat QA after expansion to 126 sources."""

    def test_fetch_submits_curated_expansion_before_aggregators(self):
        import unittest.mock as mock
        started = []

        def collect_fn(urls, log=None, timeout=None):
            started.append(("sub", urls[0], timeout))
            return []

        def telegram_fn(channel, limit=None, log_fn=None,
                        deadline=None):
            started.append(("tg", channel, deadline))
            return []

        with mock.patch.object(run_scan, "FETCH_WORKERS", 1):
            run_scan.fetch_prioritized_links(
                collect_fn=collect_fn, telegram_fn=telegram_fn,
                log_fn=lambda _m: None,
                deadline=run_scan.time.time() + 600)
        self.assertEqual(len(started), 128)  # +1 direct, no fetch
        urls = [u for kind, u, _t in started if kind == "sub"]
        caa = next(i for i, u in enumerate(urls)
                   if "iran-verified" in u)
        pawdroid = next(i for i, u in enumerate(urls)
                        if "Pawdroid" in u)
        van = next(i for i, u in enumerate(urls)
                   if "zieng2" in u)
        # Priority 2 curated beats priority 3 Van subs and
        # priority 5 aggregators in the fetch queue.
        self.assertLess(caa, van)
        self.assertLess(caa, pawdroid)
        # Every subscription fetch carries a total-time budget.
        self.assertTrue(all(
            t is not None and 0 < t <= run_scan.FETCH_SOURCE_TIMEOUT
            for kind, _u, t in started if kind == "sub"))
        self.assertTrue(all(
            d is not None for kind, _c, d in started if kind == "tg"))

    def test_fetch_text_total_timeout_slow_drip(self):
        import time as _time

        class Drip:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read1(self, _n):
                _time.sleep(0.2)
                return b"x" * 10

        started = _time.time()
        with self.assertRaises(TimeoutError):
            core.fetch_text("https://example.com/sub", timeout=0.35,
                            opener=lambda req, timeout=None: Drip())
        self.assertLess(_time.time() - started, 1.0)

        class Fast(Drip):
            def read1(self, _n):
                return b"vless://x" if not hasattr(
                    self, "_done") else b""

            def __enter__(self):
                self._done = False
                return self

        # read1 returning b"" ends the body.
        fast = Fast()
        calls = []

        def read1(_n):
            calls.append(1)
            return b"hello" if len(calls) == 1 else b""

        fast.read1 = read1
        self.assertEqual(
            core.fetch_text("https://example.com/sub", timeout=5,
                            opener=lambda req, timeout=None: fast),
            "hello")

    def test_telegram_fetch_respects_deadline(self):
        import time as _time
        calls = []

        def opener(req, timeout=None):
            calls.append(timeout)
            raise AssertionError("must not fetch past deadline")

        links = run_scan.fetch_telegram_channel(
            "SomeChannel", opener=opener, log_fn=lambda _m: None,
            deadline=_time.time() - 1)
        self.assertEqual(links, [])
        self.assertEqual(calls, [])

    def test_alive_top_plain_before_fresh_nonplain_and_diverse(self):
        prev_plain = make_plain("prev-plain", speed=5)
        prev_plain.is_previous = True
        fresh_ss = make_result("fresh-ss", speed=100, protocol="ss")
        fresh_ss.config.params = {}
        top, _h, _m, _n = run_scan.select_alive_top(
            [fresh_ss, prev_plain], limit=2)
        self.assertEqual([r.config.name for r in top],
                         ["prev-plain", "fresh-ss"])
        # Ten credentials on one server/exit must not fill the
        # top 10 when distinct plain servers exist; backfill
        # still reaches 10 when they do not.
        same = []
        for i in range(15):
            r = make_plain("same-%d" % i, speed=100 - i,
                           host="same.example.com")
            r.config.raw = (
                "vless://00000000-0000-0000-0000-%012d@"
                "same.example.com:443?security=tls&type=tcp"
                "&sni=same.example.com#s%d" % (i, i))
            r.config.credential = (
                "00000000-0000-0000-0000-%012d" % i)
            r.exit_ip = "192.0.2.1"
            same.append(r)
        distinct = [make_plain("dist-%d" % i, speed=10 - i)
                    for i in range(5)]
        for i, r in enumerate(distinct):
            r.exit_ip = "192.0.2.%d" % (10 + i)
        top, _h, _m, _n = run_scan.select_alive_top(
            same + distinct, limit=10)
        self.assertEqual(len(top), 10)
        self.assertGreaterEqual(
            len({(r.config.host, r.config.port) for r in top}), 6)
        top, _h, _m, _n = run_scan.select_alive_top(same, limit=10)
        self.assertEqual(len(top), 10)  # quantity via backfill

    def test_catalog_embed_alignment_and_cap(self):
        links = ["vless://u%d@h%d.example.com:443#x" % (i, i)
                 for i in range(400)]
        catalog = {
            "total": 400, "alive_total": 400,
            "counts": {"DE": 400}, "type_counts": {"plain": 400},
            "countries": {"DE": {
                "code": "DE", "name_fa": "آلمان",
                "flag": "🇩🇪", "count": 400, "alive_count": 400,
                "links": "\n".join(links), "flags": "2" * 400,
                "types": "0" * 400}}}
        with tempfile.TemporaryDirectory() as tmp:
            payload = run_scan.write_latest_top10(
                [], [tmp], catalog_payload=catalog,
                qualified_pool=[], speed_pool_results=[])
        entry = payload["countries"]["DE"]
        self.assertEqual(entry["embedded_count"], 300)
        self.assertEqual(payload["embedded_total"], 300)
        self.assertEqual(len(entry["links"].splitlines()), 300)
        self.assertEqual(len(entry["flags"]), 300)
        self.assertEqual(len(entry["types"]), 300)
        self.assertEqual(payload["catalog_total"], 400)

    def test_stage_budgets_fit_hard_deadline(self):
        self.assertEqual(run_scan.FETCH_DEADLINE_SECONDS, 180)
        self.assertEqual(run_scan.FETCH_WORKERS, 129)
        self.assertLessEqual(run_scan.FETCH_SOURCE_TIMEOUT, 60)
        self.assertEqual(run_scan.TCP_DEADLINE_SECONDS, 390)
        self.assertEqual(run_scan.STAGE1_DEADLINE_SECONDS, 570)
        self.assertEqual(run_scan.DEADLINE_SECONDS, 780)
        # Tunnel window after a full TCP stage; speed+deep+save
        # window after a full tunnel stage (speed to +540, deep
        # reserve 75s to +615, save reserve 45s to +660).
        self.assertGreaterEqual(
            run_scan.STAGE1_DEADLINE_SECONDS
            - run_scan.TCP_DEADLINE_SECONDS, 180)
        self.assertGreaterEqual(
            run_scan.DEADLINE_SECONDS
            - run_scan.STAGE1_DEADLINE_SECONDS, 180)
        self.assertEqual(
            run_scan.DEADLINE_SECONDS
            - run_scan.IRAN_RESERVE_SECONDS
            - run_scan.DEEP_RESERVE_SECONDS, 660)

    def test_speed_skipped_is_not_failed(self):
        cands = [make_plain("skip-%d" % i, speed=-1)
                 for i in range(3)]
        for r in cands:
            r.speed_status = "unknown"

        def speed_fn(batch, retry=False):
            for r in batch:
                r.speed_status = "skipped"

        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, lambda b: {}, lambda b: {},
            globalping_max=0, iran_max=0, log_fn=lambda *_: None)
        self.assertEqual(stats["speed_failed"], 0)
        self.assertEqual(stats["speed_tested"], 0)
        self.assertEqual(
            stats["exclusion_reasons"].get(
                "not_speed_tested_budget"), 3)


class GithubSubTest(unittest.TestCase):
    def test_de_sub_base64_one_per_line(self):
        payload = {"countries": {"DE": {
            "links": "\n".join([
                "vless://11111111-1111-4111-8111-111111111111@a.example.com:443?type=tcp&security=tls&sni=a.example.com#اسم",
                "vless://broken",
                "vless://11111111-1111-4111-8111-111111111111@a.example.com:443?type=tcp&security=tls&sni=a.example.com#dup",
            ]), "flags": "200", "types": "000"}},
            "alive_pool": []}
        files = run_scan.build_github_sub_files(payload)
        body = files["subs/country/DE.txt"]
        lines = base64.b64decode(body).decode().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith("#config-1"))
        self.assertNotIn("اسم", lines[0])
        # Every sub is built: all/alive/all-1/scan-1 parts, country,
        # all 10 types and all 10 country+type combos (empty ones
        # included), each with a no-extension alias, plus index.json.
        self.assertEqual(len(files), 2 * (4 + 1 + 10 + 10) + 1)
        index = json.loads(files["subs/index.json"])
        self.assertEqual(index["all"], 1)
        self.assertIn("subs/type/reality.txt", index["empty"])
        self.assertIn("subs/all.txt", files)
        self.assertIn("subs/alive.txt", files)
        for t in run_scan.CATALOG_TYPE_KEYS:
            self.assertIn("subs/type/%s.txt" % t, files)
            self.assertIn("subs/country-type/DE-%s.txt" % t, files)
        self.assertEqual(files["subs/type/reality.txt"], "")
        # No-extension alias of every sub, identical body.
        self.assertEqual(files["subs/country/DE"], body)
        self.assertEqual(files["subs/all"], files["subs/all.txt"])
        with tempfile.TemporaryDirectory() as tmp:
            stale = os.path.join(tmp, "subs/country/ZZ.txt")
            stale_noext = os.path.join(tmp, "subs/country/YY")
            os.makedirs(os.path.dirname(stale))
            open(stale, "w").write("old")
            open(stale_noext, "w").write("old")
            written = run_scan.write_github_sub_files(payload, tmp)
            self.assertEqual(written["subs/country/DE.txt"], 1)
            self.assertEqual(len(written), len(files))
            self.assertFalse(os.path.exists(stale))
            self.assertFalse(os.path.exists(stale_noext))
            self.assertEqual(written["subs/country/DE"], 1)
            for rel in files:
                self.assertTrue(os.path.exists(os.path.join(tmp, rel)))

    def test_subs_anti_shrink_keeps_previous(self):
        u = "11111111-1111-4111-8111-111111111111"
        def payload(n):
            return {"countries": {"DE": {
                "links": "\n".join(
                    "vless://%s@h%d.example.com:443?type=tcp"
                    "&security=tls&sni=h%d.example.com#x" % (u, i, i)
                    for i in range(n)),
                "flags": "2" * n, "types": "0" * n}},
                "alive_pool": []}
        with tempfile.TemporaryDirectory() as tmp:
            written = run_scan.write_github_sub_files(payload(200), tmp)
            self.assertGreaterEqual(written["subs/all.txt"], 100)
            kept = run_scan.write_github_sub_files(payload(2), tmp)
            self.assertEqual(kept.get("_kept_previous"), 1)
            self.assertGreaterEqual(
                run_scan._sub_file_count(
                    os.path.join(tmp, "subs/all")), 100)
            forced = run_scan.write_github_sub_files(
                payload(2), tmp, allow_shrink=True)
            self.assertNotIn("_kept_previous", forced)
            self.assertLess(forced["subs/all.txt"], 100)

    def test_manual_alive_heads_alive_sub_and_dedupes(self):
        u = "11111111-1111-4111-8111-111111111111"
        manual = ("vless://%s@manual.example.com:443?type=tcp"
                  "&security=tls&sni=manual.example.com#x" % u)
        pool = ("vless://%s@pool.example.com:443?type=tcp"
                "&security=tls&sni=pool.example.com#x" % u)
        payload = {"countries": {}, "alive_pool": [{"config": pool}]}
        files = run_scan.build_github_sub_files(
            payload, manual_configs=[manual, manual, "ss://broken"])
        lines = base64.b64decode(
            files["subs/alive.txt"]).decode().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("manual.example.com", lines[0])
        index = json.loads(files["subs/index.json"])
        self.assertEqual(index["manual_alive"], 1)
        self.assertEqual(index["alive"], 2)

    def test_subs_tcp_only_before_untested(self):
        u = "11111111-1111-4111-8111-111111111111"
        payload = {"countries": {"DE": {
            "links": "\n".join([
                "vless://%s@untested.example.com:443?type=tcp"
                "&security=tls&sni=untested.example.com#x" % u,
                "vless://%s@tcp.example.com:443?type=tcp"
                "&security=tls&sni=tcp.example.com#x" % u,
                "vless://%s@alive.example.com:443?type=tcp"
                "&security=tls&sni=alive.example.com#x" % u]),
            "flags": "012", "types": "000"}},
            "alive_pool": []}
        files = run_scan.build_github_sub_files(payload)
        lines = base64.b64decode(
            files["subs/all.txt"]).decode().splitlines()
        hosts = [line.split("@")[1].split(":")[0] for line in lines]
        self.assertEqual(hosts, ["alive.example.com",
                                 "tcp.example.com",
                                 "untested.example.com"])



class QualityRankingTests(unittest.TestCase):
    """2026-12-27 quality ranking: sustained throughput, real
    delay, YouTube/HTTPS, weak filtering, shared-server penalty.
    Synthetic data only."""

    def _distinct(self, res, idx):
        res.exit_ip = "192.0.2.%d" % (idx + 1)
        res.ip_asn = "AS%d Example" % (65100 + idx)
        return res

    def _strong_ss(self, name, idx=0, speed=20):
        res = make_result(name, speed=speed, protocol="ss",
                          host="%s.example.com" % name)
        res.config.params = {}
        res.sustained_mbps = speed
        res.youtube_ok = True
        res.https_ok = True
        res.usability_status = "ok"
        res.delay_ms = 200
        return self._distinct(res, idx)

    def test_weak_plain_sinks_below_strong_nonplain(self):
        weak_plain = self._distinct(
            make_plain("weak-plain", speed=0.8), 1)
        strong = self._strong_ss("strong-ss", idx=2)
        self.assertEqual(run_scan.quality_band(weak_plain), 3)
        self.assertTrue(run_scan.is_proven_weak(weak_plain))
        top, _h, _m, _n = run_scan.select_alive_top(
            [weak_plain, strong], limit=2)
        self.assertEqual([r.config.name for r in top],
                         ["strong-ss", "weak-plain"])
        # Weak filtered from top10 when alternatives exist.
        plains = [self._distinct(
            make_plain("good-%d" % i, speed=10 + i), 10 + i)
            for i in range(10)]
        top, _h, _m, _n = run_scan.select_alive_top(
            plains + [weak_plain], limit=10)
        self.assertNotIn("weak-plain",
                         [r.config.name for r in top])
        # ...but weak still fills when it is all there is.
        top, _h, _m, _n = run_scan.select_alive_top(
            [weak_plain], limit=10)
        self.assertEqual(len(top), 1)

    def test_telegram_and_previous_do_not_outweigh_speed(self):
        tg_slow = self._distinct(make_plain(
            "tg-slow", speed=2.1, source_label="TG:Chan"), 1)
        fast = self._distinct(make_plain("fast", speed=50), 2)
        top, _h, _m, _n = run_scan.select_alive_top(
            [tg_slow, fast], limit=2)
        self.assertEqual(top[0].config.name, "fast")
        prev_strong = self._distinct(
            make_plain("prev-strong", speed=50), 3)
        prev_strong.is_previous = True
        fresh_weak = self._distinct(
            make_plain("fresh-weak", speed=2.1), 4)
        top, _h, _m, _n = run_scan.select_alive_top(
            [fresh_weak, prev_strong], limit=2)
        self.assertEqual(top[0].config.name, "prev-strong")

    def test_quality_band_youtube_https_and_failed(self):
        yt_blocked = make_plain("yt-blocked", speed=20)
        yt_blocked.sustained_mbps = 20
        yt_blocked.youtube_ok = False
        yt_blocked.https_ok = True
        yt_blocked.usability_status = "ok"
        self.assertEqual(run_scan.quality_band(yt_blocked), 1)
        both_dead = make_plain("both-dead", speed=20)
        both_dead.sustained_mbps = 20
        both_dead.youtube_ok = False
        both_dead.https_ok = False
        both_dead.usability_status = "ok"
        self.assertEqual(run_scan.quality_band(both_dead), 3)
        failed = make_plain("speed-failed", speed=-1)
        self.assertEqual(run_scan.quality_band(failed), 3)
        deep_failed = make_plain("deep-failed", speed=30)
        deep_failed.usability_status = "failed"
        self.assertEqual(run_scan.quality_band(deep_failed), 3)

    def test_real_delay_penalised_in_quality_score(self):
        low = self._distinct(make_plain("low-delay", speed=10), 1)
        low.delay_ms = 120
        high = self._distinct(make_plain("high-delay", speed=10), 2)
        high.delay_ms = 1800
        top, _h, _m, _n = run_scan.select_alive_top(
            [high, low], limit=2)
        self.assertEqual(top[0].config.name, "low-delay")

    def test_shared_server_penalty_and_alive_pool_dedupe(self):
        shared = []
        for i in range(8):
            r = make_plain("shared-%d" % i, speed=20,
                           host="shared.example.com")
            r.exit_ip = "192.0.2.50"
            r.ip_asn = "AS65999 Shared"
            r.config.credential = "cred-%d" % i
            shared.append(r)
        distinct = self._distinct(make_plain("distinct", speed=20), 3)
        run_scan.annotate_shared_penalty(shared + [distinct])
        self.assertGreater(shared[0].shared_penalty,
                           distinct.shared_penalty)
        pool = run_scan.select_alive_pool(shared + [distinct],
                                          limit=10)
        hosts = [(r.config.host, r.config.port) for r in pool]
        # One distinct + backfill only as needed for quantity.
        self.assertEqual(pool[0].config.name, "distinct")
        self.assertEqual(len(pool), 9)
        self.assertGreaterEqual(len(set(hosts)), 2)

    def test_alive_pool_excludes_weak_when_alternatives(self):
        good = [self._distinct(make_plain("g%d" % i, speed=10), i)
                for i in range(10)]
        weak = [self._distinct(make_plain("w%d" % i, speed=0.5),
                               20 + i) for i in range(5)]
        pool = run_scan.select_alive_pool(good + weak, limit=10)
        self.assertEqual(len(pool), 10)
        self.assertTrue(all(not run_scan.is_proven_weak(r)
                            for r in pool))

    def test_speed_pool_first50_no_weak_and_tg_quota_nonweak(self):
        good = [self._distinct(make_plain("g%d" % i, speed=10), i)
                for i in range(60)]
        weak_tg = [self._distinct(make_plain(
            "wtg%d" % i, speed=0.5, source_label="TG:C"), 100 + i)
            for i in range(30)]
        pool = run_scan.select_speed_pool(good + weak_tg, limit=50)
        self.assertEqual(len(pool), 50)
        self.assertTrue(all(not run_scan.is_proven_weak(r)
                            for r in pool))

    def test_by_country_dedupes_by_server(self):
        same = [make_plain("same-%d" % i, speed=20 - i,
                           host="same.example.com", country="DE")
                for i in range(5)]
        for i, r in enumerate(same):
            r.exit_ip = "192.0.2.%d" % (30 + i)
        other = self._distinct(
            make_plain("other", speed=5, country="DE"), 40)
        by_country = run_scan.select_by_country(same + [other])
        hosts = [r.config.host for r in by_country["DE"]]
        self.assertEqual(hosts.count("same.example.com"), 1)
        self.assertEqual(len(by_country["DE"]), 2)

    def test_deep_candidates_diverse_and_include_failed_plain(self):
        cands = []
        for i in range(30):
            r = self._distinct(make_plain("plain-%d" % i, speed=10), i)
            cands.append(r)
        failed_plain = self._distinct(
            make_plain("failed-plain", speed=-1), 40)
        cands.append(failed_plain)
        for i in range(10):
            r = make_result("reality-%d" % i, speed=100,
                            host="r%d.example.com" % i)
            cands.append(self._distinct(r, 50 + i))
        # Same server duplicates must not eat deep slots.
        for i in range(5):
            r = make_plain("dup-%d" % i, speed=50,
                           host="plain-0.example.com")
            cands.append(self._distinct(r, 70 + i))
        batch = run_scan.select_deep_candidates(cands, cap=20)
        self.assertEqual(len(batch), 20)
        hosts = [(r.config.host, r.config.port) for r in batch]
        self.assertEqual(len(hosts), len(set(hosts)))
        plain_share = sum(1 for r in batch
                          if run_scan.pattern_tier(r.config) < 2)
        self.assertGreaterEqual(plain_share, 15)
        big = run_scan.select_deep_candidates(cands, cap=200)
        self.assertIn("failed-plain",
                      [r.config.name for r in big])

    def test_partial_download_timeout_is_measured_rate(self):
        class DripSocket:
            def __init__(self):
                self.calls = 0
            def settimeout(self, _t):
                pass
            def sendall(self, _d):
                pass
            def recv(self, _size):
                self.calls += 1
                if self.calls == 1:
                    return (b"HTTP/1.1 200 OK" + bytes([13,10])
                            + b"Content-Length: 10485760"
                            + bytes([13,10,13,10])
                            + b"x" * 65536)
                import time as _t
                _t.sleep(0.05)
                return b"x" * 65536
            def close(self):
                pass
        measured = core.http_download_via_socks(
            1080, "speed.example", "/__down?bytes=10485760",
            use_tls=False, timeout=0.22, max_bytes=10 * 1024 * 1024,
            _connect=lambda *_a, **_k: DripSocket(),
            partial_on_timeout=True)
        self.assertTrue(measured["timed_out"])
        self.assertGreater(measured["bytes"], 100000)
        self.assertGreater(measured["mbps"], 0)

    def test_measure_speed_tiny_body_is_not_a_speed(self):
        tester = core.TunnelTester("unused")
        tester._start_core = lambda cfg: (None, 1080, None)
        tester._stop_core = lambda proc, tmp: None
        orig = core.http_download_via_socks
        core.http_download_via_socks = lambda *a, **k: {
            "status": 200, "bytes": 10000, "seconds": 0.01,
            "mbps": 8.0, "ttfb_ms": 5.0, "timed_out": False}
        try:
            res = make_plain("tiny", speed=-1)
            tester.measure_speed(res, max_bytes=1024 * 1024)
        finally:
            core.http_download_via_socks = orig
        self.assertEqual(res.speed_status, "failed")
        self.assertEqual(res.speed_mbps, -1)

    def test_measure_usability_delay_and_partial_sustained(self):
        tester = core.TunnelTester("unused")
        tester._start_core = lambda cfg: (None, 1080, None)
        tester._stop_core = lambda proc, tmp: None
        orig_get = core.http_get_via_socks_full
        orig_dl = core.http_download_via_socks
        core.http_get_via_socks_full = lambda *a, **k: (204, {}, b"")
        core.http_download_via_socks = lambda *a, **k: {
            "status": 200, "bytes": 1024 * 1024, "seconds": 8.0,
            "mbps": 1.05, "ttfb_ms": 300.0, "timed_out": True}
        try:
            res = make_plain("deep-slow", speed=50)
            tester.measure_usability(res)
        finally:
            core.http_get_via_socks_full = orig_get
            core.http_download_via_socks = orig_dl
        self.assertTrue(res.youtube_ok)
        self.assertTrue(res.https_ok)
        self.assertGreaterEqual(res.delay_ms, 0)
        self.assertAlmostEqual(res.sustained_mbps, 1.05)
        self.assertEqual(run_scan.quality_band(res), 3)

    def test_catalog_qualities_and_weak_order(self):
        weak = self._distinct(
            make_plain("cat-weak", speed=0.5, country="DE"), 1)
        strong = self._strong_ss("cat-strong", idx=2)
        strong.country = "DE"
        payload = run_scan.build_all_catalog_payload(
            [weak.config, strong.config],
            {id(weak.config): weak, id(strong.config): strong},
            {id(weak.config): "DE", id(strong.config): "DE"})
        entry = payload["countries"]["DE"]
        self.assertIn("cat-strong.example.com",
                      entry["links"].splitlines()[0])
        self.assertEqual(entry["qualities"][0], "0")
        self.assertEqual(entry["qualities"][1], "3")

    def test_embedded_slice_weak_plain_does_not_fill(self):
        links, flags, types, qualities = [], "", "", ""
        for i in range(350):
            links.append("vless://u@w%d.example.com:443#x" % i)
            flags += "2"; types += "0"; qualities += "3"
        for i in range(50):
            links.append("vless://u@s%d.example.com:443#x" % i)
            flags += "2"; types += "7"; qualities += "0"
        picked = run_scan.select_embedded_indices(
            links, flags, types, qualities=qualities)
        picked_types = [types[i] for i in picked]
        self.assertEqual(picked_types.count("7"), 50)
        # Strong SS rows come before weak plain in the slice.
        self.assertEqual(types[picked[0]], "7")

    def test_subs_global_order_and_server_cap(self):
        u = "11111111-1111-4111-8111-111111111111"
        payload = {"countries": {
            "DE": {"links": "\n".join(
                "vless://%s@weak%d.example.com:443?type=tcp"
                "&security=tls&sni=weak%d.example.com#x" % (u, i, i)
                for i in range(3)),
                "flags": "222", "types": "000",
                "qualities": "333"},
            "NL": {"links": "\n".join(
                "vless://11111111-1111-4111-8111-%012d"
                "@strong.example.com:443?type=tcp"
                "&security=tls&sni=strong.example.com#x" % i
                for i in range(4)),
                "flags": "2222", "types": "0000",
                "qualities": "0000"}},
            "alive_pool": []}
        files = run_scan.build_github_sub_files(payload)
        lines = base64.b64decode(
            files["subs/all.txt"]).decode().splitlines()
        self.assertIn("strong.example.com", lines[0])
        # No per-server cap: every distinct credential is kept.
        self.assertEqual(
            sum(1 for l in lines if "strong.example.com" in l), 4)
        self.assertIn("weak", lines[-1])

    def test_stamp_pool_does_not_carry_stale_speed(self):
        now = 1_800_000_000.0
        plain = make_plain("pool-x", iran="home", speed=30)
        plain.sustained_mbps = 25
        plain.youtube_ok = True
        plain.usability_status = "ok"
        state = {"version": 1, "configs": {}, "pool": []}
        run_scan.update_pool(state, [plain], now_ts=now)
        self.assertEqual(len(state["pool"]), 1)
        fresh = make_plain("pool-x", speed=-1)
        fresh.config.raw = plain.config.raw
        fresh.speed_status = "unknown"
        stamped = run_scan.stamp_pool_evidence(
            [fresh], state, now_ts=now + 3600)
        self.assertEqual(stamped, 1)
        self.assertEqual(fresh.speed_status, "unknown")
        self.assertEqual(fresh.sustained_mbps, -1)
        self.assertFalse(fresh.youtube_ok)
        self.assertEqual(fresh.prev_sustained_mbps, 25)

    def test_update_pool_keeps_alive_decent_without_iran_probe(self):
        plain = make_plain("alive-decent", speed=10)
        weak = make_plain("alive-weak", speed=0.5)
        state = {"version": 1, "configs": {}, "pool": []}
        pool = run_scan.update_pool(
            state, [plain, weak], now_ts=1_800_000_000.0)
        self.assertEqual(len(pool), 1)
        self.assertIn("alive-decent", pool[0]["raw"])

    def test_qualify_reserves_deep_window(self):
        cands = [self._distinct(
            make_plain("q%d" % i, speed=-1, host="q%d.example.com" % i),
            i) for i in range(20)]
        for r in cands:
            r.speed_status = "unknown"
        now = [0.0]
        events = []
        def speed_fn(batch, retry=False):
            events.append("speed")
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 10
            now[0] = 960.0  # past deadline - deep reserve
        def usability_fn(batch):
            events.append("deep")
            for r in batch:
                r.sustained_mbps = 6; r.youtube_ok = True
                r.https_ok = True; r.usability_status = "ok"
        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, lambda b: {}, lambda b: {},
            usability_fn=usability_fn, deadline=1000.0,
            clock=lambda: now[0], globalping_max=0, iran_max=0,
            log_fn=lambda *_: None)
        self.assertIn("deep", events)
        self.assertGreater(stats["deep_tested"], 0)
        self.assertGreater(stats["deep_https_ok"], 0)

    def test_payload_carries_is_previous_for_worker_label(self):
        # QA round 2: worker.js labels قبلی/تکراری from
        # item.is_previous, but _payload_items never emitted it.
        prev = make_plain("prev-cfg", speed=10)
        prev.is_previous = True
        fresh = make_plain("fresh-cfg", speed=10)
        payload = run_scan.build_latest_top10_payload([prev, fresh])
        by_name = {i["original_name"]: i for i in payload["items"]}
        self.assertTrue(by_name["prev-cfg"]["is_previous"])
        self.assertFalse(by_name["fresh-cfg"]["is_previous"])
        # Tier/score the Worker now sorts top50 by ride along too.
        self.assertIn("recommendation_tier", by_name["prev-cfg"])
        self.assertIn("quality_score", by_name["prev-cfg"])

    def test_dedup_by_exit_ip_keeps_backup(self):
        items = []
        for i in range(4):
            r = make_plain("exit-%d" % i, speed=10,
                           host="e%d.example.com" % i)
            r.exit_ip = "192.0.2.99"
            items.append(r)
        kept = core.dedup_by_exit_ip(
            items, prefer_first=True, max_per_exit=2)
        self.assertEqual(len(kept), 2)
        kept = core.dedup_by_exit_ip(items, prefer_first=True)
        self.assertEqual(len(kept), 1)


class Round3Tests(unittest.TestCase):
    """2026-12-27 live latest_top10 (pre-fix): speeds ~99Mbps,
    deep_youtube_ok=60 > deep_tested=52, alive_pool 196
    plain_ip + 4 plain_domain of 472 plain tunnel-ok."""

    def test_deep_stats_one_population(self):
        ok = make_plain("deep-ok", speed=10)
        ok.usability_status = "ok"; ok.youtube_ok = True
        ok.https_ok = True; ok.sustained_mbps = 10
        running = make_plain("deep-running", speed=10)
        # In flight at the stage deadline: YouTube already
        # answered, usability not yet settled. This exact state
        # produced deep_youtube_ok > deep_tested live.
        running.usability_status = "running"
        running.deep_attempted = True
        running.youtube_ok = True; running.https_ok = True
        failed = make_plain("deep-failed", speed=10)
        failed.usability_status = "failed"
        failed.deep_attempted = True
        stale = make_plain("deep-stale", speed=10)
        stale.youtube_ok = True  # never attempted this run
        stats = run_scan._deep_stats([ok, running, failed, stale])
        self.assertEqual(stats["deep_tested"], 3)
        self.assertEqual(
            (stats["deep_ok"], stats["deep_failed"],
             stats["deep_running"]), (1, 1, 1))
        self.assertEqual(stats["deep_youtube_ok"], 2)
        self.assertEqual(stats["deep_https_ok"], 2)
        for key in ("deep_youtube_ok", "deep_https_ok",
                    "deep_ge5", "deep_ge2", "deep_weak"):
            self.assertLessEqual(stats[key], stats["deep_tested"],
                                 key)

    def test_qualify_deep_counters_consistent_with_running(self):
        cands = []
        for i in range(6):
            r = make_plain(f"r3-deep-{i}", speed=-1,
                           host=f"r3d{i}.example.com")
            r.speed_status = "unknown"
            r.exit_ip = f"192.0.2.{100 + i}"
            cands.append(r)

        def speed_fn(batch, retry=False):
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 10

        def usability_fn(batch):
            for i, r in enumerate(batch):
                r.deep_attempted = True
                r.youtube_ok = True
                if i < 4:
                    r.usability_status = "ok"
                    r.sustained_mbps = 6
                else:  # abandoned at deadline, still running
                    r.usability_status = "running"

        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, lambda b: {}, lambda b: {},
            usability_fn=usability_fn, target=3,
            globalping_max=0, iran_max=0,
            log_fn=lambda *_: None)
        self.assertEqual(stats["deep_tested"], 6)
        self.assertEqual(stats["deep_youtube_ok"], 6)
        self.assertEqual(stats["deep_running"], 2)
        self.assertLessEqual(stats["deep_youtube_ok"],
                             stats["deep_tested"])

    def test_measure_usability_failure_states(self):
        tester = core.TunnelTester("unused")
        tester._stop_core = lambda proc, tmp: None

        def boom(cfg):
            raise RuntimeError("core exited")
        tester._start_core = boom
        res = make_plain("deep-boom", speed=10)
        tester.measure_usability(res)
        self.assertTrue(res.deep_attempted)
        self.assertEqual(res.usability_status, "failed")

    def test_speed_sanity_clamp_and_label(self):
        self.assertEqual(core.clamp_reported_mbps(99.4),
                         (core.MAX_REPORTED_MBPS, True))
        self.assertEqual(core.clamp_reported_mbps(float("inf")),
                         (core.MAX_REPORTED_MBPS, True))
        self.assertEqual(core.clamp_reported_mbps(float("nan")),
                         (core.MAX_REPORTED_MBPS, True))
        self.assertEqual(core.clamp_reported_mbps(12.5),
                         (12.5, False))
        self.assertEqual(core.clamp_reported_mbps(-1), (-1.0, False))

        tester = core.TunnelTester("unused")
        tester._start_core = lambda cfg: (None, 1080, None)
        tester._stop_core = lambda proc, tmp: None
        orig_get = core.http_get_via_socks_full
        orig_dl = core.http_download_via_socks
        core.http_get_via_socks_full = lambda *a, **k: (204, {}, b"")
        # Whole 10MB payload in 0.84s: the ~99Mbps artifact.
        core.http_download_via_socks = lambda *a, **k: {
            "status": 200, "bytes": 10 * 1024 * 1024,
            "seconds": 0.84, "mbps": 99.9, "ttfb_ms": 100.0,
            "timed_out": False}
        try:
            res = make_plain("deep-fast", speed=99.9)
            tester.measure_usability(res)
            burst = make_plain("burst-fast", speed=-1)
            tester.measure_speed(burst, max_bytes=1024 * 1024)
        finally:
            core.http_get_via_socks_full = orig_get
            core.http_download_via_socks = orig_dl
        self.assertEqual(res.sustained_mbps,
                         core.MAX_REPORTED_MBPS)
        self.assertTrue(res.sustained_capped)
        self.assertEqual(res.speed_mbps, core.MAX_REPORTED_MBPS)
        self.assertTrue(res.speed_capped)
        self.assertEqual(burst.speed_mbps,
                         core.MAX_REPORTED_MBPS)
        self.assertTrue(burst.speed_capped)
        self.assertEqual(run_scan.effective_speed(res),
                         core.MAX_REPORTED_MBPS)
        self.assertTrue(run_scan.speed_is_capped(res))
        payload = run_scan.build_latest_top10_payload([res])
        item = payload["items"][0]
        self.assertEqual(item["sustained_mbps"],
                         core.MAX_REPORTED_MBPS)
        self.assertTrue(item["sustained_capped"])
        self.assertIn("≥50.00 Mbps",
                      run_scan.format_latest_top10_text(payload))

    def test_implicit_sni_domain_is_plain_domain(self):
        # No sni= in the link: the core presents SNI=<domain>
        # (build_outbound), so this is plain_domain on the wire,
        # not a tier-2 lookalike and never plain_ip.
        cfg = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000"
            "@node.example.com:443?security=tls&type=tcp#implicit")
        self.assertTrue(run_scan.is_domain_tcp_tls(cfg))
        self.assertFalse(run_scan.is_ip_no_sni_tcp_tls(cfg))
        self.assertEqual(run_scan.config_pattern_class(cfg),
                         "plain_domain_sni")
        self.assertEqual(run_scan.pattern_tier(cfg), 0)
        self.assertTrue(run_scan.sni_is_implicit(cfg))
        self.assertEqual(run_scan.pattern_rank(cfg), 0.25)
        self.assertEqual(
            core.build_outbound(cfg)["tls"]["server_name"],
            "node.example.com")
        # Trojan without sni/peer and VMess domain without
        # sni/host are the same implicit shape.
        trojan = core.parse_config(
            "trojan://secret@node2.example.com:8443?type=tcp#t")
        self.assertTrue(run_scan.is_domain_tcp_tls(trojan))
        data = {"v": "2", "ps": "x", "add": "node3.example.com",
                "port": "443",
                "id": "00000000-0000-0000-0000-000000000000",
                "aid": "0", "net": "tcp", "type": "none",
                "host": "", "path": "", "tls": "tls", "sni": ""}
        vmess = core.parse_config(
            "vmess://" + base64.b64encode(
                json.dumps(data).encode()).decode())
        self.assertTrue(run_scan.is_domain_tcp_tls(vmess))
        self.assertEqual(run_scan.pattern_rank(vmess), 0.75)
        # Explicit SNI still ranks above implicit, implicit
        # above bare-IP plain; mismatched SNI stays non-plain.
        explicit = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000"
            "@node.example.com:443?security=tls&type=tcp"
            "&sni=node.example.com#explicit")
        self.assertEqual(run_scan.pattern_rank(explicit), 0)
        self.assertGreater(
            run_scan.iran_reachability_score(explicit),
            run_scan.iran_reachability_score(cfg))
        ip_plain = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000"
            "@203.0.113.9:443?security=tls&type=tcp"
            "&host=node.example.com#ip")
        # host= is not SNI for a bare IP: still plain_ip.
        self.assertTrue(run_scan.is_ip_no_sni_tcp_tls(ip_plain))
        self.assertLess(run_scan.pattern_rank(cfg),
                        run_scan.pattern_rank(ip_plain))
        mismatch = core.parse_config(
            "vless://00000000-0000-0000-0000-000000000000"
            "@node.example.com:443?security=tls&type=tcp"
            "&sni=www.other.example#mismatch")
        self.assertFalse(run_scan.is_plain_tcp_tls(mismatch))

    def test_dedup_keeps_implicit_domain_plain_copy(self):
        # Same host:port, per-host cap 1: the implicit-SNI plain
        # copy must win over Reality copies (it previously got
        # no plain bonus in dedup quality scoring).
        links = [
            "vless://11111111-1111-4111-8111-111111111111"
            "@node.example.com:443?security=reality&type=tcp"
            "&sni=www.example.com&pbk=abc#reality",
            "vless://22222222-2222-4222-8222-222222222222"
            "@node.example.com:443?security=tls&type=tcp#implicit",
        ]
        configs = [core.parse_config(link) for link in links]
        kept = core.dedup_configs(configs, max_per_host_port=1)
        self.assertEqual(len(kept), 1)
        self.assertTrue(run_scan.is_domain_tcp_tls(kept[0]))

    def test_qualify_pool_includes_implicit_rank(self):
        # pattern_rank 0.25 must not fall out of the qualify
        # pool bucketing (fixed rank tuple dropped unknown
        # ranks from the whole pool).
        cands = []
        for i in range(4):
            r = make_plain(f"r3-imp-{i}", speed=-1,
                           host=f"imp{i}.example.com")
            del r.config.params["sni"]
            r.speed_status = "unknown"
            r.exit_ip = f"192.0.2.{120 + i}"
            cands.append(r)
        seen = []

        def speed_fn(batch, retry=False):
            seen.extend(r.config.name for r in batch)
            for r in batch:
                r.speed_status = "ok"; r.speed_mbps = 10

        _t, stats = run_scan.qualify_candidates(
            cands, speed_fn, lambda b: {}, lambda b: {},
            target=2, globalping_max=0, iran_max=0,
            log_fn=lambda *_: None)
        self.assertEqual(sorted(seen),
                         [f"r3-imp-{i}" for i in range(4)])
        self.assertEqual(stats["pool_plain"], 4)

    def test_alive_pool_domain_plain_above_ip_flood(self):
        explicit = make_plain("alive-explicit", speed=5)
        implicit = make_plain("alive-implicit", speed=5)
        del implicit.config.params["sni"]
        ips = []
        for i in range(20):
            r = make_plain(f"alive-ip-{i}", domain=False,
                           speed=99, host=f"203.0.113.{10 + i}")
            r.exit_ip = f"198.51.100.{10 + i}"
            r.ip_asn = f"AS{65600 + i} Example"
            ips.append(r)
        explicit.exit_ip = "198.51.100.1"
        implicit.exit_ip = "198.51.100.2"
        pool = run_scan.select_alive_pool(
            ips + [implicit, explicit], limit=10)
        self.assertEqual([r.config.name for r in pool[:2]],
                         ["alive-explicit", "alive-implicit"])


class Round4SourcesUiTests(unittest.TestCase):
    """2026-12-27 round-4: source health/dead-source reporting,
    Telegram depth vs fetch budget, honest speed labels,
    catalog counts vs deliverable subs. Synthetic only."""

    def test_fetch_health_classifies_every_source(self):
        health = {}
        limits = {}

        def collect_fn(urls, log=None, timeout=None):
            url = urls[0]
            if "Pawdroid" in url:
                log("  fetch failed: URLError")
                return []
            if "aiboboxx" in url:
                log("  -> 0 config(s)")
                return []
            return ["vless://u@h.example.com:443#x"]

        def telegram_fn(channel, limit=None, log_fn=None,
                        deadline=None):
            limits[channel] = limit
            if channel == "foxrayiran":
                log_fn("Telegram channel foxrayiran: HTTP 404, "
                       "skipping")
                return []
            if channel == "DailyV2RY":
                log_fn("Telegram channel DailyV2RY: HTTP 429, "
                       "skipping (rate-limited)")
                return ["vless://u@h.example.com:443#x"]
            return ["vless://u@h.example.com:443#x"]

        run_scan.fetch_prioritized_links(
            collect_fn=collect_fn, telegram_fn=telegram_fn,
            log_fn=lambda _m: None,
            deadline=run_scan.time.time() + 600,
            health_out=health)
        self.assertEqual(len(health), 129)
        by_label = {row["label"]: row["status"]
                    for row in health.values()}
        self.assertEqual(by_label["Pawdroid"], "failed")
        self.assertEqual(by_label["aiboboxx"], "empty")
        self.assertEqual(by_label["TG:foxrayiran"], "failed")
        self.assertEqual(by_label["TG:DailyV2RY"], "partial")
        self.assertEqual(by_label["CNT-Cafe"], "ok")
        self.assertEqual(by_label["Van-direct"], "ok")
        summary = run_scan.source_health_summary(health)
        self.assertEqual(summary["configured"], 129)
        self.assertEqual(summary["empty"], 1)
        self.assertEqual(summary["failed"], 2)
        self.assertEqual(summary["partial"], 1)
        self.assertEqual(summary["with_configs"], 126)
        self.assertIn("aiboboxx", summary["empty_sources"])
        # Depth: primary channels 150, extra channels 100.
        for channel in run_scan.TELEGRAM_CHANNELS:
            self.assertEqual(limits[channel], 500)
        for channel in run_scan.EXTRA_TELEGRAM_CHANNELS:
            self.assertEqual(limits[channel], 300)

    def test_fetch_health_deadline_is_inconclusive(self):
        health = {}
        out = run_scan.fetch_prioritized_links(
            collect_fn=lambda *a, **k: [],
            telegram_fn=lambda *a, **k: [],
            log_fn=lambda _m: None,
            deadline=run_scan.time.time() - 1,
            health_out=health)
        self.assertEqual(out, [])
        self.assertEqual(len(health), 129)
        self.assertTrue(all(row["status"] == "deadline"
                            for row in health.values()))

    def test_source_stats_seed_dead_sources(self):
        health = {}
        run_scan.fetch_prioritized_links(
            collect_fn=lambda urls, log=None, timeout=None: [],
            telegram_fn=lambda *a, **k: [],
            log_fn=lambda _m: None,
            deadline=run_scan.time.time() + 600,
            health_out=health)
        stats = run_scan.build_source_stats(
            [], [], [], [], [], [], [], health=health)
        # All 126 configured sources appear even with zero
        # fetched configs; dead ones are not silently absent.
        self.assertEqual(len(stats), 129)
        statuses = [row["status"] for row in stats.values()]
        self.assertEqual(statuses.count("empty"), 128)
        self.assertEqual(statuses.count("ok"), 1)  # Van-direct
        lines = []
        run_scan.log_source_stats(stats, log_fn=lines.append)
        self.assertTrue(any("Source health: 129 configured, "
                            "0 with configs, 128 empty" in line
                            for line in lines))

    def test_source_health_streaks_and_pruning(self):
        sources = run_scan.ordered_preset_sources()
        sid = sources[0][3]
        label = sources[0][1]
        state = {"source_health": {
            "gone:old/source": {"label": "gone", "status": "empty",
                                "empty_streak": 9,
                                "last_seen": 1000.0},
            sid: {"label": label, "status": "empty",
                  "empty_streak": 2, "last_seen": 1000.0}}}
        now = 1000.0 + 86400
        health = {sid: {"label": label, "status": "failed",
                        "count": 0}}
        streaks = run_scan.record_source_health(state, health,
                                                now_ts=now)
        self.assertEqual(streaks[sid], 3)
        self.assertNotIn("gone:old/source",
                         state["source_health"])
        summary = run_scan.source_health_summary(health, streaks)
        self.assertEqual(summary["prune_candidates"], [label])
        # Deadline miss neither extends nor resets the streak;
        # a successful fetch resets it.
        streaks = run_scan.record_source_health(
            state, {sid: {"label": label, "status": "deadline",
                          "count": 0}}, now_ts=now + 86400)
        self.assertEqual(streaks[sid], 3)
        streaks = run_scan.record_source_health(
            state, {sid: {"label": label, "status": "ok",
                          "count": 5}}, now_ts=now + 2 * 86400)
        self.assertEqual(streaks[sid], 0)
        # Stale entries (>30d) are pruned.
        run_scan.record_source_health(state, {},
                                      now_ts=now + 40 * 86400)
        self.assertEqual(state["source_health"], {})

    def test_top10_text_sustained_speed_and_labels(self):
        payload = {"generated_at": "t", "items": [
            {"rank": 1, "name": "a", "iran_status": "alive",
             "latency_ms": 90, "speed_mbps": 50.0,
             "speed_capped": True, "sustained_mbps": 5.0,
             "sustained_capped": False, "config": "vless://a"},
            {"rank": 2, "name": "b", "iran_status": "alive",
             "latency_ms": -1, "speed_mbps": 42.0,
             "speed_capped": False, "sustained_mbps": None,
             "config": "vless://b"},
            {"rank": 3, "name": "c", "iran_status": "alive",
             "latency_ms": None, "speed_mbps": 0.0,
             "sustained_mbps": 0.0, "config": "vless://c"}]}
        text = run_scan.format_latest_top10_text(payload)
        # Sustained figure wins; capped burst does not leak.
        self.assertIn("سرعت دانلود پایدار 5.00 Mbps", text)
        self.assertNotIn("≥50.00", text)
        self.assertIn("سرعت دانلود (تست کوتاه) 42.00 Mbps", text)
        self.assertIn("پینگ اسکنر نامشخص", text)
        self.assertNotIn("-1ms", text)
        self.assertIn("عملاً صفر", text)

    def test_telegram_message_health_and_subs_counts(self):
        funnel = {"raw_fetched": 1000, "deduped_count": 800,
                  "proxy_count": 10,
                  "source_health": {"configured": 128},
                  "subs": {"all": 700, "alive": 90}}
        msg = run_scan.build_telegram_message(funnel, [])
        self.assertEqual(msg, "✅ اسکن انجام شد\n"
                              "همه کانفیگ‌ها: 1000\n"
                              "بعد حذف تکراری: 800\n"
                              "پروکسی‌ها: 10\n")


if __name__ == "__main__":
    unittest.main()



class FullFetchCompletenessTests(unittest.TestCase):
    def test_duke_mehdi_source_present_once(self):
        urls = [u for _p, _l, u, _s in run_scan.ordered_preset_sources()]
        self.assertEqual(sum("DukeMehdi" in (u or "") for u in urls), 1)

    def test_mixed_plain_and_base64_source_loses_nothing(self):
        import base64 as _b64
        plain = "vless://11111111-1111-4111-8111-111111111111@a.example.com:443#x"
        hidden = "trojan://pw@b.example.com:443#y"
        blob = _b64.b64encode(hidden.encode()).decode()
        found = core.decode_subscription(plain + "\n" + blob)
        self.assertIn(plain, found)
        self.assertIn(hidden, found)

    def test_no_per_host_cap_by_default(self):
        links = [
            "vless://%08d-1111-4111-8111-111111111111@same.example.com:443#x" % i
            for i in range(10)]
        configs, stats = run_scan.prepare_prioritized(
            [(x, "t", 5, "t:1") for x in links], log_fn=lambda _m: None)
        self.assertEqual(len(configs), 10)
        self.assertEqual(stats["per_host_removed"], 0)


class AllSubPartsTest(unittest.TestCase):
    def test_all_split_into_phone_sized_parts(self):
        links = [
            "vless://%08d-1111-4111-8111-111111111111@h%d.example.com:443#x"
            % (i, i) for i in range(4500)]
        payload = {"countries": {"DE": {
            "links": "\n".join(links), "flags": "0" * len(links),
            "types": "0" * len(links)}}, "alive_pool": []}
        files = run_scan.build_github_sub_files(payload)
        counts = []
        for rel in ("subs/all-1.txt", "subs/all-2.txt",
                    "subs/all-3.txt"):
            counts.append(len(base64.b64decode(
                files[rel]).decode().splitlines()))
            self.assertIn(rel[:-4], files)  # no-extension alias
        self.assertEqual(counts, [2000, 2000, 500])
        index = json.loads(files["subs/index.json"])
        self.assertEqual(index["all"], 4500)
        self.assertEqual(index["all_parts"], counts)

    def test_subs_built_from_full_catalog_not_embedded(self):
        links = [
            "vless://%08d-1111-4111-8111-111111111111@h%d.example.com:443#x"
            % (i, i) for i in range(5000)]
        catalog = {"countries": {"DE": {
            "links": "\n".join(links), "flags": "0" * len(links),
            "types": "0" * len(links)}}}
        payload = {"countries": {"DE": {
            "links": links[0], "flags": "0", "types": "0"}},
            "alive_pool": []}
        files = run_scan.build_github_sub_files(
            payload, catalog=catalog)
        index = json.loads(files["subs/index.json"])
        self.assertEqual(index["all"], 5000)
        self.assertEqual(index["all_parts"], [2000, 2000, 1000])

    def test_vmess_name_in_ps_no_fragment(self):
        # v2rayNG drops VMess lines carrying a #name fragment
        # (it base64-decodes the whole tail); name must be in ps.
        raw = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "x", "add": "a.example.com",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0", "net": "tcp", "type": "none",
            "tls": "tls", "sni": "a.example.com"}).encode()).decode()
        lines = run_scan.subscription_lines([raw])
        self.assertEqual(len(lines), 1)
        self.assertNotIn("#", lines[0])
        j = json.loads(base64.b64decode(
            lines[0][len("vmess://"):], validate=True))
        self.assertEqual(j["ps"], "config-1")

    def test_vmess_standard_base64_with_padding(self):
        raw = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "x", "add": "a.example.com",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0", "net": "ws", "type": "none",
            "host": "a.example.com", "path": "/ws?ed=2048",
            "tls": "tls", "sni": "a.example.com",
            "alpn": "h2,http/1.1", "fp": "chrome"}).encode()).decode()
        out = run_scan.sanitize_config_for_sub(raw)
        body = out[len("vmess://"):]
        self.assertNotIn("-", body)
        self.assertNotIn("_", body)
        json.loads(base64.b64decode(body, validate=True))


class DnsMultiIpTests(unittest.TestCase):
    """2026-12-29: tcp_check took only getaddrinfo's first answer,
    so a domain whose first answer was unreachable IPv6 / a dead A
    record was discarded even when a later answer worked."""

    def setUp(self):
        core.clear_dns_cache()

    def tearDown(self):
        core.clear_dns_cache()

    def test_resolve_hosts_ipv4_first_deduped(self):
        import socket
        from unittest import mock
        infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "",
             ("2001:db8::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("203.0.113.7", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("203.0.113.7", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("203.0.113.8", 0)),
        ]
        with mock.patch.object(core.socket, "getaddrinfo",
                               return_value=infos):
            self.assertEqual(
                core.resolve_hosts("Example.COM"),
                ("203.0.113.7", "203.0.113.8", "2001:db8::1"))
            self.assertEqual(core.resolve_host("example.com"),
                             "203.0.113.7")

    def test_tcp_check_falls_through_dead_answers(self):
        from unittest import mock
        attempts = []

        class FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_connect(addr, timeout=None):
            attempts.append(addr[0])
            if addr[0] != "203.0.113.8":
                raise OSError("unreachable")
            return FakeConn()

        with mock.patch.object(core.socket, "create_connection",
                               side_effect=fake_connect):
            ok, latency = core.tcp_check(
                "example.com", 443, timeout=0.5,
                resolver=lambda h: ("2001:db8::1", "203.0.113.7",
                                    "203.0.113.8"))
        self.assertTrue(ok)
        self.assertGreaterEqual(latency, 0)
        self.assertEqual(attempts, ["2001:db8::1", "203.0.113.7",
                                    "203.0.113.8"])

    def test_tcp_check_string_resolver_and_no_answers(self):
        ok, latency = core.tcp_check(
            "example.com", 443, resolver=lambda h: None)
        self.assertEqual((ok, latency), (False, -1))
        ok, latency = core.tcp_check(
            "example.com", 443, resolver=lambda h: ())
        self.assertEqual((ok, latency), (False, -1))
