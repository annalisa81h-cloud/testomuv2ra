import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import run_scan
import scanner_core as core


def make_result(name, *, iran="unknown", speed=-1, latency=100,
                country="TR", muse_usable=False, muse_status=403,
                ip_risky=True, host=None):
    host = host or f"{name}.example.com"
    cfg = core.Config(
        raw=f"vless://00000000-0000-0000-0000-000000000000@{host}:443"
            f"?security=reality&type=tcp#{name}",
        protocol="vless", host=host, port=443, name=name,
        params={"security": "reality", "type": "tcp"})
    cfg.source_label = "test"
    cfg.source_priority = 3
    cfg.source_position = 0
    res = core.Result(
        config=cfg, tunnel_ok=True, exit_ip=f"203.0.113.{abs(hash(name)) % 200 + 1}",
        country=country, latency_ms=latency,
        muse_usable=muse_usable, muse_status=muse_status,
        ip_risky=ip_risky, ip_org="Example Hosting", ip_asn="AS64500 Example")
    res.iran_ok = res.iran_tested = 0
    res.gp_ok = res.gp_tested = 0
    if iran == "home":
        res.gp_ok, res.gp_tested = 2, 3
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
        self.assertEqual(payload["criteria"],
                         "iran_reachability_then_measured_speed")
        first = payload["items"][0]
        self.assertEqual(first["rank"], 1)
        self.assertEqual(first["iran_status"], "iran_home_ok")
        self.assertEqual(first["speed_mbps"], 100)
        self.assertTrue(first["config"].startswith("vless://"))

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
        self.assertIn("vless://", text)

    def test_telegram_inline_keyboard_payload(self):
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
        button = captured["body"]["reply_markup"]["inline_keyboard"][0][0]
        self.assertEqual(button["callback_data"], "top10")
        self.assertEqual(button["text"], "دریافت ۱۰ کانفیگ برتر")

    def test_bounded_speed_download_measurement(self):
        body = b"x" * 4096
        payload = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n"
            b"Connection: close\r\n\r\n" + body)
        fake = FakeSocket(payload)
        times = iter([100.0, 100.5])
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

    def test_hourly_message_has_button_text_and_no_claude_funnel(self):
        top10 = [make_result("one", iran="home", speed=10)]
        message = run_scan.build_telegram_message(
            {"fetched": 100, "after_dedup": 80, "working": 20,
             "finalists": 10},
            top10, when="2026-12-25 22:00")
        self.assertIn("اسکن ساعتی", message)
        self.assertIn("دریافت ۱۰ کانفیگ برتر", message)
        self.assertIn("تست Muse", message)  # explicitly says removed
        self.assertNotIn("کشور Muse ←", message)
        self.assertNotIn("vless://", message)


if __name__ == "__main__":
    unittest.main()
