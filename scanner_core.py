#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MuseWarpHunter — open-source Windows GUI (also runs on Linux/macOS).

Checks V2Ray-style subscription configs in a 3-stage funnel so no test
runs for configs that cannot pass it (v9). Before ANY network test the
full fetched list is parsed and aggressively deduped (exact links,
remark/parameter-order variants, same endpoint+credential, and a cap
per host:port), with the counts logged and shown in the funnel.
  Stage 1 "Works?"          TCP pre-check, then ONE lightweight tunnel
                             request (exit IP + country) for survivors,
                             deduped by exit IP.
  Stage 2 "Muse country?"  Pure local allowlist filter, zero network.
  Stage 3 "Works for Muse?" Only stage-2 survivors get the real
                             muse.ai + auth.meta.com HTTPS endpoint tests
                             (unauthenticated, no credentials), the second
                             geo cross-check and hosting/proxy risk rating.
One click on "⚡ Add Free Config Sources" adds preset free sources;
"☁ Add WARP (free)" registers/caches one free Cloudflare WARP account,
tests it through the same pipeline and exports warp.conf/WARP_v2rayN.json.
WARP registration itself has a fallback chain (v9, after a TLS handshake
timeout from Iran): direct with retries -> system proxy -> bootstrap
through a working config via a local sing-box SOCKS5 tunnel -> clear
manual v2rayN TUN workaround message.
The original config links are exported untouched, plus a human-readable
REPORT.txt note in the output folder. "Usable" is tiered: clean
(non-hosting) IPs are the real recommendation (Muse_Usable_Clean.txt);
risky hosting/proxy IPs may still give "something went wrong" in Muse
because a muse.ai homepage 200 does not prove login works.

Python 3 standard library only. No pip dependencies to run from source:
    python app.py

The tunnel core (sing-box) ships as a SEPARATE small download
(sing-box-core-windows.zip) so this program zip stays tiny. Extract that
core zip next to this program so there is a core/ folder beside app.py /
the exe — or use Settings > Download Core. Once found, the core is copied
to a persistent per-user folder and reused by future versions, so it is
only needed once. xray.exe is detected and reported but sing-box is used
for testing because it also supports Hysteria2.
"""

import base64
from collections import Counter
import csv
import datetime
import hashlib
import html
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

APP_VERSION = "v9"
APP_NAME = "MuseWarpHunter " + APP_VERSION
CORE_ZIP_NAME = "sing-box-core-windows.zip"
SUPPORTED_SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2")
DEFAULT_EXCLUDED_COUNTRIES = "IR,RU"
# Strict Muse launch-country allowlist (Dec 2026, editable in the GUI as
# rollout changes). Exit country must be IN this list; merely not being
# excluded is no longer enough (that marked e.g. TR/GE usable in v3).
# Note: IN (India) is iPhone/WhatsApp only per Muse docs.
MUSE_LAUNCH_COUNTRIES = (
    "US CA MX BR GB "  # Americas + UK
    "AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT "
    "RO SK SI ES SE "  # EU-27
    "CH NO IS LI "  # EFTA
    "JP KR TW HK SG AU NZ "  # Asia-Pacific
    "AE SA QA KW OM BH IL IN"  # Middle East + India
).split()
DEFAULT_ALLOWED_COUNTRIES = ",".join(MUSE_LAUNCH_COUNTRIES)
MUSE_HOST = "muse.ai"
AUTH_HOST = "auth.meta.com"
# Sanity cap for reported download speeds. The bounded payloads
# (1MB burst / 10MB sustained) saturate on fast datacenter
# tunnels: the whole payload landing in well under a second
# produced ~99Mbps "speeds" that are a payload-size artifact,
# not a measurement distinguishing configs (and nothing like
# what the user's ISP will see). Rates above the cap are stored
# as the cap and flagged capped, to be labelled ">= 50 Mbps".
MAX_REPORTED_MBPS = 50.0


def clamp_reported_mbps(mbps):
    """(reported_mbps, capped) for a raw measured rate.

    Negative/unknown passes through uncapped; non-finite raw
    rates (inf/nan from a near-zero elapsed time) become the
    cap, flagged capped, instead of leaking into payloads."""
    try:
        value = float(mbps)
    except (TypeError, ValueError):
        return -1.0, False
    if value < 0:
        return value, False
    if value != value or value in (float("inf"), float("-inf")) \
            or value > MAX_REPORTED_MBPS:
        return MAX_REPORTED_MBPS, True
    return value, False

# ---------------------------------------------------------------------------
# Preset free-config sources (added in v5, kept since)
# ---------------------------------------------------------------------------
# Van asked for one button that automatically adds these links for sub
# testing. PRESET_SOURCES / PRESET_CONFIGS are exactly the links he gave;
# EXTRA_FREE_SOURCES are additional well-known free-config subscriptions
# verified live (HTTP 200/206, content sampled and containing real
# vless/vmess/trojan/ss/hysteria2 links or base64 of them) on 2026-12-24.
# Edit these lists freely — the button reads them as-is.
PRESET_SOURCES = (
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub4.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub5.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub6.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub7.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub8.txt",
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt#Patterniha-F",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/mix.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/iran/configs_base64.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
)
PRESET_CONFIGS = (
    "vless://55bd4521-3f45-4749-9855-6f37d0140984@c624e4g.de22.hopnode.icu:443?type=grpc&security=reality&sni=c624e4g.de22.hopnode.icu&host=475640fa45ba&pbk=qZIL43kCkh-WichXervj5xEtf9lvA6b3h_QnEajANAg&sid=c65dcdc7948e0259&fp=firefox#DE%20VLESS-01%20%7C%20free-nodes",
    "vless://b4ec7f6b-b41e-4018-9f76-19204e138db9@139.162.91.182:443?type=ws&security=reality&sni=itunes.apple.com&path=%2Fws&host=itunes.apple.com&pbk=k0o_QkU2gSE5m1a6tWbkkZ-Z28GTj30UHW8cHWCulzU&sid=db1a5f5e&fp=chrome#JP%20VLESS-02%20%7C%20free-nodes",
    "vless://54a84681-99f5-4cff-b42a-832746b0877d@time.is:443?type=ws&security=tls&sni=xx.jimobenpao.com&path=%2F&host=xx.jimobenpao.com&fp=chrome#US%20VLESS-03%20%7C%20free-nodes",
    "vless://54a84681-99f5-4cff-b42a-832746b0877d@104.17.139.169:443?type=ws&security=tls&sni=xx.jimobenpao.com&path=%2F&host=xx.jimobenpao.com&fp=chrome#US%20VLESS-04%20%7C%20free-nodes",
    "vless://e9a26cdb-9557-4575-971b-49ce16f905ac@170.62.194.101:443?type=tcp&security=reality&sni=anytype.io&flow=xtls-rprx-vision&pbk=1hvOFOrLi0wFaffJzd_0VnH6XVQybLcCqDd_vatXM1A&sid=eb3f70d5c2adb308&fp=chrome#DE%20VLESS-05%20%7C%20free-nodes",
    "vmess://eyJ2IjoiMiIsInBzIjoiR0IgVk1FU1MtMDYgfCBmcmVlLW5vZGVzIiwiYWRkIjoiMTIwLjQ4LjEzMy4xNjIiLCJwb3J0IjoxMDA4NiwiaWQiOiI0NGU0YjE3NC1mYzNkLTQ0ZGEtOTRjNS00ZWYxMmRkZWRkMzMiLCJhaWQiOjAsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6IiIsInBhdGgiOiIvIiwidGxzIjoibm9uZSIsInNuaSI6IiJ9",
    "vless://e9a26cdb-9557-4575-971b-49ce16f905ac@170.62.194.103:443?security=reality&type=tcp&sni=anytype.io&fp=chrome&flow=xtls-rprx-vision&sid=eb3f70d5c2adb308&pbk=1hvOFOrLi0wFaffJzd_0VnH6XVQybLcCqDd_vatXM1A&encryption=none#DE%20VLESS-07%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.45:19999?#DE%20SS-08%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.36:19999?#DE%20SS-09%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.90:19999?#DE%20SS-10%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.27:19999?#DE%20SS-11%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.63:19999?#DE%20SS-12%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.54:19999?#DE%20SS-13%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.72:19999?#DE%20SS-14%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.99:19999?#DE%20SS-15%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.81:19999?#DE%20SS-16%20%7C%20free-nodes",
    "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@202.50.253.18:19999?#DE%20SS-17%20%7C%20free-nodes",
    "vless://0a3432cd-74b8-413a-896d-f51492b030bc@104.160.44.254:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=portal.citygrainla.com&fp=firefox&pbk=BlSccfT5tvDIOS7v9VaPd0ulUNhUdvlMjGiNzDNDUHE&sid=051f20c2344a2dfd&type=tcp&headerType=none&host=portal.citygrainla.com&path=%2F#US%20VLESS-18%20%7C%20free-nodes",
    "vless://2af77824-f83d-4f50-9dd0-560bb6e7cd45@107.172.214.195:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=academy.nvidia.com&fp=firefox&pbk=jK8yu9AMtNQ4J_uKE1inAzJr6V5J4GNK3sAN6nZBbUo&type=tcp&headerType=none&host=academy.nvidia.com&path=%2F#US%20VLESS-19%20%7C%20free-nodes",
    "vless://e9a8144e-5237-488a-afb1-9ca3d8d54c80@152.175.6.229:31884?encryption=none&security=tls&sni=hk010.zestapp778.com&fp=chrome&type=tcp&headerType=none#HK%20VLESS-20%20%7C%20free-nodes",
)
# Additional verified free-config sources: (display name, subscription URL).
# First three added in v8 after Van asked where to find CLEAN configs;
# each fetched and counted on 2026-12-24: CNT-Cafe main sub = 201 parsed
# configs (repo claims tested from a real Iranian residential IP, ~200
# working, refreshed 6x/day); Alirewa sub1 = top-100 base64, 100 parsed
# (config.txt ~2000 also added after Van approved bigger lists);
# morpheusadam lite = 280 parsed of 300 claimed (best.txt ~1036 and
# all.txt 39k+ deliberately NOT added). Fresher/curated lists raise the
# odds of a non-datacenter exit; no free list guarantees clean IPs.
EXTRA_FREE_SOURCES = (
    ("CNT-Cafe/Public-Configs (Iran-tested, ~200)",
     "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs"),
    ("Alirewa/V2ray-Configs (top 100)",
     "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt"),
    ("Alirewa/V2ray-Configs (full ~2000)",
     "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt"),
    ("morpheusadam/v2ray-config (lite ~300)",
     "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt"),
    ("Pawdroid/Free-servers",
     "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("aiboboxx/v2rayfree",
     "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/sub"),
    ("ermaozi/get_subscribe (reachable)",
     "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/reachable/v2ray.txt"),
    ("mheidari98/.proxy (vless)",
     "https://raw.githubusercontent.com/mheidari98/.proxy/main/vless"),
    ("argh94/Proxy-List",
     "https://raw.githubusercontent.com/argh94/Proxy-List/main/All_Config.txt"),
    ("roosterkid/openproxylist",
     "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt"),
    ("iboxz/free-v2ray-collector",
     "https://raw.githubusercontent.com/iboxz/free-v2ray-collector/main/main/mix.txt"),
    ("V2RayRoot/V2RayConfig (vless)",
     "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt"),
    ("MohammadBahemmat/V2ray-Collector (vless)",
     "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/vless_servers.txt"),
    ("ALIILAPRO/v2rayNG-Config",
     "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt"),
    ("peasoft/NoMoreWalls",
     "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt"),
    ("barry-far/Sub9", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub9.txt"),
    ("barry-far/Sub10", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub10.txt"),
    ("barry-far/Sub11", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub11.txt"),
    ("barry-far/Sub12", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub12.txt"),
    ("barry-far/Sub13", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub13.txt"),
    ("barry-far/Sub14", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub14.txt"),
    ("barry-far/Sub15", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub15.txt"),
    ("barry-far/Sub16", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub16.txt"),
    ("barry-far/Sub17", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub17.txt"),
    ("MahanKenway/trojan", "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/trojan.txt"),
    ("MahanKenway/vless", "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vless.txt"),
    ("MahanKenway/ss", "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/ss.txt"),
    ("0xRadikal/trojan", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/trojan.txt"),
    ("0xRadikal/Countries-US", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_States.txt"),
    ("0xRadikal/Countries-GB", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_Kingdom.txt"),
    ("0xRadikal/Countries-DE", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Germany.txt"),
    ("0xRadikal/Countries-FR", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/France.txt"),
    ("0xRadikal/Countries-FI", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Finland.txt"),
    ("0xRadikal/Countries-NL", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/The_Netherlands.txt"),
    ("0xRadikal/Countries-CA", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Canada.txt"),
    ("0xRadikal/Countries-SE", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Sweden.txt"),
    ("0xRadikal/Countries-CH", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Switzerland.txt"),
    ("0xRadikal/Countries-TR", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Turkey.txt"),
    ("morpheusadam/all (~100k)", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt"),
    ("morpheusadam/tls", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/tls.txt"),
    ("morpheusadam/best", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt"),
    ("morpheusadam/vless", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/vless.txt"),
    ("barry-far/All_Configs_Sub", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt"),
    ("barry-far/Splitted-vless", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt"),
    ("0xRadikal/all", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs.txt"),
    ("0xRadikal/light", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/light/configs.txt"),
    ("0xRadikal/heavy", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/heavy/configs.txt"),
    ("0xRadikal/fast", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt"),
    ("0xRadikal/secure", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt"),
    ("0xRadikal/vless", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt"),
    ("0xRadikal/vmess", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vmess.txt"),
    ("0xRadikal/shadowsocks", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/shadowsocks.txt"),
    ("Alirewa/sub2", "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub2.txt"),
    ("Alirewa/sub3", "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub3.txt"),
    ("MahanKenway/vmess", "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vmess.txt"),
    ("MahanKenway/mix_sub", "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/mix_sub.txt"),
    ("patterniha/base64", "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs_base64.txt"),
    # Verified 2026-12-26 (HTTP 200, decoded + parsed, counts only):
    # CAA iran-verified 457 (repo claims Iran-connectivity tested,
    # refreshed 3-hourly), CAA all 2839, lagzian tested-all 226,
    # PSG mix 292 (82 Telegram channels), MhdiTaheri mix 1820,
    # MatinGhanbari super 200 / all 3957 (356 plain-shape),
    # mohammadaz2 282, Kolandone lite 40, vorz1k 89+85+64,
    # morpheus verified 460 / verified-iran 62 / top 30 / iran
    # 2645, Surfboard TGParse mixed 7616, miladtahanian 282,
    # taheri79 mix 151, kort0881 clean trojan 2161 (733 plain).
    # Small curated/tested lists get priority 2-3 in run_scan so
    # their copy wins dedup over big-aggregator copies; the big
    # aggregators stay priority 4-5. Rejected after fetch-check:
    # yebekhe mix (404), lagzian IranConfigCollector (404),
    # ndsphonemy mobile (0 configs), Leon406 vless (21k/7.7MB),
    # mirrorrepomagic EbraSha (30k/6.7MB), Argh94 (13.5k vless),
    # youfoundamin mixed_iran (stale: Actions banned upstream).
    ("CAA-iran-verified (CAA-Family/CAA_V2ray)",
     "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/iran-verified.txt"),
    ("CAA-all (CAA-Family/CAA_V2ray)",
     "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/All-Configs"),
    ("lagzian-SS-Collector (tested all)",
     "https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64"),
    ("PSG-mix (itsyebekhe/PSG)",
     "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/mix"),
    ("MhdiTaheri-mix (MhdiTaheri/V2rayCollector)",
     "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix"),
    ("Matin-super (MatinGhanbari/v2ray-configs)",
     "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt"),
    ("Matin-all (MatinGhanbari/v2ray-configs)",
     "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt"),
    ("mohammadaz2/v2rayConfigsForYou",
     "https://raw.githubusercontent.com/mohammadaz2/v2rayConfigsForYou/main/configs.txt"),
    ("Kolandone-lite (Kolandone/v2raycollector)",
     "https://raw.githubusercontent.com/Kolandone/v2raycollector/main/config_lite.txt"),
    ("vorz1k/supreme-1",
     "https://raw.githubusercontent.com/vorz1k/v2box/main/supreme_vpns_1.txt"),
    ("vorz1k/supreme-2",
     "https://raw.githubusercontent.com/vorz1k/v2box/main/supreme_vpns_2.txt"),
    ("vorz1k/supreme-3",
     "https://raw.githubusercontent.com/vorz1k/v2box/main/supreme_vpns_3.txt"),
    ("morpheus-verified (morpheusadam/v2ray-config)",
     "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt"),
    ("morpheus-verified-iran (morpheusadam/v2ray-config)",
     "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt"),
    ("morpheus-top (morpheusadam/v2ray-config)",
     "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/top.txt"),
    ("morpheus-iran (morpheusadam/v2ray-config)",
     "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt"),
    ("Surfboard-mixed (Surfboardv2ray/TGParse)",
     "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed"),
    ("miladtahanian/V2RayCFGDumper",
     "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/refs/heads/main/sub.txt"),
    ("taheri79-mix (taheri79/V2rayCollector)",
     "https://raw.githubusercontent.com/taheri79/V2rayCollector/main/sub/base64/mix"),
    ("kort0881-trojan (kort0881/vpn-vless-configs-russia)",
     "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/trojan.txt"),
    # Added 2026-12-29 at میلاد's request; live-checked same day:
    # 14,239 config links, all parseable (4.1MB plain list).
    ("DukeMehdi-all (DukeMehdi/FreeList-V2ray-Configs)",
     "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/refs/heads/main/Configs/All-DukeMehdi-Configs.txt"),
    # Added 2026-12-29: Iran top-100 checked list, live-verified
    # 100 parseable configs (the all_valid files were empty).
    ("sakha1370-iran-top100 (sakha1370/OpenRay)",
     "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output_iran/iran_top100.txt"),
    ("sakha1370-iran-verified (sakha1370/OpenRay)",
     "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/site_access/aistudio_iran_verified.txt"),
)
FREE_SOURCES_SAFETY_NOTE = (
    "Free public configs run through unknown servers: node operators can "
    "observe traffic metadata (and anything not encrypted). Use them for "
    "testing/reachability only, avoid sensitive logins and banking through "
    "them, and prefer clean IPs from Muse_Usable_Clean.txt."
)


def all_preset_links():
    """Every link the ⚡ button adds: Van's subs + extra sources + configs."""
    return (list(PRESET_SOURCES)
            + [url for _name, url in EXTRA_FREE_SOURCES]
            + list(PRESET_CONFIGS))


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def norm_host(host):
    """Canonical host for dedup keys: lower-case, no trailing dot,
    compressed IP literal (so EXAMPLE.com. == example.com and
    0:0::1 == ::1)."""
    value = str(host or "").strip().lower().strip("[]").rstrip(".")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value


def norm_credential(protocol, credential):
    """UUID credentials are case-insensitive; passwords are not."""
    value = str(credential or "")
    if protocol in ("vless", "vmess") and _UUID_RE.match(value.strip()):
        return value.strip().lower()
    return value


@dataclass
class Config:
    """One parsed config link. `raw` is the untouched original link."""

    raw: str
    protocol: str  # vless / vmess / trojan / ss / hysteria2
    host: str
    port: int
    name: str = ""
    credential: str = ""  # uuid / password / method:password (for dedup)
    params: dict = field(default_factory=dict)  # query params (lower-cased keys)
    vmess: dict = field(default_factory=dict)  # decoded vmess JSON, if any

    def dedup_key(self):
        return (self.protocol, norm_host(self.host), self.port,
                norm_credential(self.protocol, self.credential))


@dataclass
class Result:
    config: Config
    tcp_ok: bool = False
    tcp_latency_ms: float = -1
    tunnel_ok: bool = False
    exit_ip: str = ""
    country: str = ""  # ISO country code of the exit IP
    latency_ms: float = -1  # latency through the tunnel (or TCP if no core)
    muse_ok: bool = False
    muse_usable: bool = False
    muse_status: int = 0  # HTTP status from https://muse.ai/
    auth_status: int = 0  # HTTP status from https://auth.meta.com/
    ip_type: str = ""  # e.g. "residential", "hosting", "proxy", "mobile"
    ip_risky: bool = False  # hosting/proxy exit IP (may trigger errors)
    ip_org: str = ""  # ISP/org from geo lookup (ASN keyword risk check)
    ip_asn: str = ""  # ASN / AS name from geo lookup
    ip_relation: str = ""  # exit IP vs server host: same / different / ?
    muse_server: str = ""  # Server/CDN headers seen from muse.ai
    auth_server: str = ""  # Server/CDN headers seen from auth.meta.com
    endpoint_note: str = ""  # e.g. "endpoint reachable, login not proven"
    muse_risk: str = ""  # clean / risky-hosting-IP / endpoint-blocked / ...
    country_mismatch: bool = False  # ip-api vs ipwho.is disagree on country
    speed_mbps: float = -1  # measured download throughput through tunnel
    speed_bytes: int = 0
    speed_seconds: float = 0
    speed_status: str = "unknown"  # ok / failed / unknown
    # True when the raw rate exceeded MAX_REPORTED_MBPS and the
    # stored figure is the cap, to be labelled ">= cap" (the
    # bounded payload saturates: 10MB in <1s on a datacenter
    # runner reported ~99Mbps, which says nothing about the
    # user's ISP and must not be shown as a precise speed).
    speed_capped: bool = False
    sustained_mbps: float = -1  # sustained download through tunnel
    sustained_bytes: int = 0
    sustained_seconds: float = 0
    sustained_capped: bool = False
    youtube_ok: bool = False  # youtube.com reachable through tunnel
    youtube_status: int = 0
    https_ok: bool = False  # general HTTPS (google generate_204)
    # unknown = not attempted, running = attempt in flight (or
    # abandoned at a stage deadline), ok/failed = completed.
    usability_status: str = "unknown"
    deep_attempted: bool = False  # deep test started at least once
    # Real delay through the tunnel (ms): generate_204 request time
    # in the deep test, else download TTFB incl. SOCKS+TLS setup.
    # latency_ms alone is a plain-HTTP geo lookup and proved a poor
    # proxy for how a config feels in v2rayNG ("real delay").
    delay_ms: float = -1
    youtube_ms: float = -1
    https_ms: float = -1
    ttfb_ms: float = -1
    reason: str = ""
    stage: int = 0  # furthest funnel stage reached / rejected at (1-3)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _b64decode_padded(text):
    """Decode base64 that may be urlsafe and/or missing padding."""
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def _parse_query(query):
    params = {}
    for key, value in urllib.parse.parse_qsl(query, keep_blank_values=True):
        params[key.lower()] = value
    return params


def _split_host_port(netloc):
    """Return (host, port) from a netloc that may contain userinfo/IPv6."""
    hostport = netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):  # IPv6 literal
        end = hostport.find("]")
        if end < 0:
            return "", 443
        host = hostport[1:end]
        rest = hostport[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
        return host, port
    if ":" in hostport:
        host, _, port_s = hostport.rpartition(":")
        return host, int(port_s) if port_s.isdigit() else 443
    return hostport, 443


def parse_config(link):
    """Parse one config link. Returns Config or None if unsupported/broken."""
    link = link.strip()
    if not link or "://" not in link:
        return None
    scheme = link.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None
    try:
        if scheme == "vmess":
            cfg = _parse_vmess(link)
        elif scheme == "ss":
            cfg = _parse_shadowsocks(link)
        else:
            cfg = _parse_url_style(link, scheme)
    except Exception:
        return None
    # Reject impossible endpoints instead of cataloguing/testing
    # them (port 0 / 99999, whitespace hosts from broken links).
    if cfg is None or not str(cfg.host).strip() \
            or any(ch.isspace() for ch in str(cfg.host)) \
            or not isinstance(cfg.port, int) \
            or isinstance(cfg.port, bool) \
            or not 1 <= cfg.port <= 65535:
        return None
    return cfg


def _parse_url_style(link, scheme):
    """vless://, trojan://, hysteria2:// — standard URL shape."""
    parts = urllib.parse.urlsplit(link)
    host, port = _split_host_port(parts.netloc)
    if not host:
        return None
    credential = urllib.parse.unquote(parts.username or "")
    protocol = "hysteria2" if scheme in ("hysteria2", "hy2") else scheme
    return Config(
        raw=link,
        protocol=protocol,
        host=host,
        port=port,
        name=urllib.parse.unquote(parts.fragment or ""),
        credential=credential,
        params=_parse_query(parts.query),
    )


def _parse_vmess(link):
    payload = link[len("vmess://"):].split("#", 1)[0]
    data = json.loads(_b64decode_padded(payload).decode("utf-8", "replace"))
    host = str(data.get("add", ""))
    if not host:
        return None
    return Config(
        raw=link,
        protocol="vmess",
        host=host,
        port=int(data.get("port", 443)),
        name=str(data.get("ps", "")),
        credential=str(data.get("id", "")),
        vmess=data,
    )


def _parse_shadowsocks(link):
    """Supports SIP002 (ss://base64(method:pass)@host:port) and legacy
    (ss://base64(method:pass@host:port))."""
    body = link[len("ss://"):]
    name = ""
    if "#" in body:
        body, name = body.split("#", 1)
        name = urllib.parse.unquote(name)
    params = {}
    if "?" in body:
        body, query = body.split("?", 1)
        params = _parse_query(query)

    if "@" in body:  # SIP002
        userinfo, hostport = body.rsplit("@", 1)
        if ":" in userinfo and not _looks_like_b64(userinfo):
            method, password = userinfo.split(":", 1)
            method = urllib.parse.unquote(method)
            password = urllib.parse.unquote(password)
        else:
            decoded = _b64decode_padded(urllib.parse.unquote(userinfo)).decode(
                "utf-8", "replace")
            method, _, password = decoded.partition(":")
        host, port = _split_host_port(hostport)
    else:  # legacy: whole thing is base64
        decoded = _b64decode_padded(body).decode("utf-8", "replace")
        cred, _, hostport = decoded.rpartition("@")
        method, _, password = cred.partition(":")
        host, port = _split_host_port(hostport)

    if not host or not method:
        return None
    params["method"] = method
    params["password"] = password
    return Config(
        raw=link,
        protocol="ss",
        host=host,
        port=port,
        name=name,
        credential="%s:%s" % (method, password),
        params=params,
    )


def _looks_like_b64(text):
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", text)) and ":" not in text


def rename_config_link(link, new_name):
    """Return `link` with only its display name/remark changed.

    URL-style links (vless/trojan/ss/hysteria2/hy2 and similar) keep
    every byte before the fragment exactly as supplied; only the
    fragment is replaced with the URL-encoded new name. VMess links
    store the display name in the base64 JSON ``ps`` field, so that
    field is updated and the JSON is re-encoded; all other VMess
    fields and their order are preserved. A fragment is also set on
    VMess links for clients that read the remark from there.

    If a VMess payload cannot be decoded as a JSON object, fall back
    to fragment-only renaming rather than corrupting the payload.
    """
    raw = str(link or "").strip()
    name = str(new_name or "").strip()
    if not raw or "://" not in raw or not name:
        return raw
    encoded_name = urllib.parse.quote(name, safe="")
    scheme = raw.split("://", 1)[0].lower()
    if scheme == "vmess":
        body = raw[len("vmess://"):]
        payload = body.split("#", 1)[0]
        try:
            data = json.loads(
                _b64decode_padded(payload).decode("utf-8"))
        except Exception:
            data = None
        if isinstance(data, dict):
            data["ps"] = name
            encoded = base64.b64encode(json.dumps(
                data, ensure_ascii=False,
                separators=(",", ":")).encode("utf-8")).decode("ascii")
            return "vmess://%s#%s" % (encoded, encoded_name)
    base = raw.split("#", 1)[0]
    return "%s#%s" % (base, encoded_name)


_CONFIG_LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>\"'`]+",
    re.IGNORECASE)
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")


def _clean_extracted_link(link):
    link = html.unescape(link).strip().rstrip(".,;")
    for close, open_ in ((")", "("), ("]", "["), ("}", "{")):
        while link.endswith(close) and link.count(close) > link.count(open_):
            link = link[:-1].rstrip(".,;")
    return link


def extract_links(text):
    """Pull every supported config link out of arbitrary text.

    Regex extraction (not whitespace tokens) so links embedded in
    HTML/markdown/prose are not dropped or corrupted by wrappers.
    Order and duplicates are preserved for raw fetch counts."""
    text = html.unescape(text or "")
    return [_clean_extracted_link(m.group(0))
            for m in _CONFIG_LINK_RE.finditer(text)]


def decode_subscription(text):
    """Return config links from subscription content.

    Union of plain links, whole-content base64, and base64 blobs
    embedded in mixed text -- a source mixing formats must not
    lose the configs in either part. Duplicates preserved."""
    text = (text or "").strip()
    if not text:
        return []
    links = extract_links(text)
    # Whole-content base64 (classic subscription format).
    compact = re.sub(r"\s+", "", text)
    try:
        decoded = _b64decode_padded(compact).decode("utf-8", "replace")
        links.extend(extract_links(decoded))
    except Exception:
        pass
    # Embedded base64 subscription blobs in mixed text.
    for blob in _B64_BLOB_RE.findall(text):
        try:
            decoded = _b64decode_padded(
                blob.replace("-", "+").replace("_", "/")).decode(
                    "utf-8", "replace")
        except Exception:
            continue
        if "://" in decoded:
            links.extend(extract_links(decoded))
    return links


_ENUM_PARAM_KEYS = {"type", "security", "fp", "encryption", "flow",
                    "headertype", "net", "tls", "scy"}


def _norm_param_value(key, value):
    value = urllib.parse.unquote(str(value)).strip()
    if key.lower() in _ENUM_PARAM_KEYS:
        value = value.lower()
    if key.lower() in ("sni", "host", "peer"):
        value = norm_host(value)
    return value


def normalized_config_key(cfg):
    """Identity ignoring #remark, parameter order and encoding variants.

    vmess: JSON field order and the ps/name field are ignored, numeric
    fields are normalised. ss: SIP002 and legacy encodings of the same
    method/password/host/port collapse to one key. URL-style: query
    parameters are sorted and unquoted, so reordered/re-encoded copies
    of the same config are duplicates.
    """
    if cfg.protocol == "vmess" and cfg.vmess:
        items = []
        for key, value in cfg.vmess.items():
            key = str(key).lower()
            if key in ("ps", "name", "remark"):
                continue
            value = str(value).strip()
            if key in ("port", "aid") and value.isdigit():
                value = str(int(value))
            if key in ("add", "sni", "host"):
                value = norm_host(value)
            if key == "id":
                value = norm_credential("vmess", value)
            if key in _ENUM_PARAM_KEYS:
                value = value.lower()
            items.append((key, value))
        return ("vmess", norm_host(cfg.host), cfg.port,
                norm_credential(cfg.protocol, cfg.credential),
                tuple(sorted(items)))
    params = tuple(sorted(
        (str(k).lower(), _norm_param_value(k, v))
        for k, v in (cfg.params or {}).items()))
    return (cfg.protocol, norm_host(cfg.host), cfg.port,
            norm_credential(cfg.protocol, cfg.credential), params)


def _config_quality_score(cfg):
    """Prefer the best-formed copy when duplicates collide.

    Plain TCP+TLS shapes (domain with matching SNI, or bare IP
    with no SNI) get a large bonus: endpoint dedup otherwise kept
    a many-parameter WS/Reality copy over the plain copy of the
    same server+credential, defeating plain-first ordering and
    losing the curated source label prepare_prioritized sorted by.
    """
    params = {str(k).lower(): v for k, v in (cfg.params or {}).items()}
    vmess = {str(k).lower(): v for k, v in (cfg.vmess or {}).items()}
    # Cap the parameter-count term: an uncapped count let a
    # junk-parameter WS/Reality copy (50+ params) outscore the
    # plain copy's bonus and survive endpoint dedup instead.
    score = min(len(params) + len(vmess), 12)
    security = str(params.get("security") or vmess.get("tls") or "").lower()
    # Mirror run_scan.config_security aliases (security=1 / tls=true
    # is plain TLS there, so it must be plain here too).
    if security in ("1", "true", "yes"):
        security = "tls"
    elif security in ("0", "false", "no", "none"):
        security = ""
    if security in ("reality", "tls"):
        score += 4
    for key in ("sni", "host", "path", "pbk", "flow", "servicename"):
        if params.get(key) or vmess.get(key):
            score += 1
    if cfg.name:
        score += 1
    if cfg.protocol == "vmess":
        transport = str(vmess.get("net") or vmess.get("network")
                        or "tcp").lower()
        header = str(vmess.get("type") or "").lower()
        sni = str(vmess.get("sni") or vmess.get("host") or "")
    else:
        transport = str(params.get("type") or params.get("network")
                        or params.get("net") or "tcp").lower()
        header = str(params.get("headertype") or "").lower()
        # peer is Trojan's SNI spelling; build_outbound ignores
        # it for VLESS (SNI falls back to the server host).
        sni = str(params.get("sni")
                  or (params.get("peer")
                      if cfg.protocol == "trojan" else "")
                  or "")
    transport = {"raw": "tcp", "websocket": "ws",
                 "splithttp": "xhttp",
                 "http-upgrade": "httpupgrade"}.get(transport, transport)
    host = norm_host(cfg.host)
    sni = norm_host(sni)
    if not sni:
        # Implicit SNI: with no explicit SNI, the core (and
        # sing-box clients) present the server domain itself as
        # SNI -- build_outbound does exactly this. A domain-host
        # TCP+TLS config with no sni= is therefore the plain
        # domain shape on the wire, not a lookalike; only a
        # bare-IP host presents no SNI. Without this, dedup
        # preferred an IP copy of the same server (plain bonus)
        # over the domain copy (no bonus).
        try:
            ipaddress.ip_address(host)
        except ValueError:
            sni = host
    tls_ok = (security == "tls"
              or (cfg.protocol == "trojan" and security in ("", "tls")))
    if tls_ok and transport == "tcp" and header != "http" \
            and cfg.protocol in ("vless", "vmess", "trojan"):
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if (not is_ip and sni and (sni == host
                                   or sni.endswith("." + host)
                                   or host.endswith("." + sni))) \
                or (is_ip and not sni):
            # Dominant, not additive-small: no amount of extra
            # parameters on a non-plain copy may outweigh plain.
            score += 1000
    return score


def dedup_configs_with_stats(configs, max_per_host_port=0):
    """Aggressive pre-scan dedup, BEFORE any network test.

    Removes, in order: (a) exact raw duplicates, (b) normalised
    duplicates (remark/parameter-order/encoding variants), (c) same
    protocol+host+port+credential even if SNI/path/name differ, and
    (d) near-duplicates beyond `max_per_host_port` per host:port
    (0 = unlimited) — free lists repeat the same servers hundreds of
    times with different credentials. Returns (unique, stats).
    """
    stats = {"input": len(configs), "exact_removed": 0,
             "normalized_removed": 0, "endpoint_removed": 0,
             "per_host_removed": 0, "output": 0, "per_protocol": {}}
    seen_raw, seen_norm, seen_endpoint = set(), {}, {}
    kept = []  # list of [cfg, endpoint_key]
    for cfg in configs:
        if cfg.raw in seen_raw:
            stats["exact_removed"] += 1
            continue
        seen_raw.add(cfg.raw)
        norm_key = normalized_config_key(cfg)
        if norm_key in seen_norm:
            stats["normalized_removed"] += 1
            # Same normalised config: keep the best-formed copy
            # (e.g. the named one) in the original slot. The
            # endpoint key is identical for normalised copies.
            slot = seen_norm[norm_key]
            if normalized_config_key(kept[slot][0]) == norm_key \
                    and _config_quality_score(cfg) > \
                    _config_quality_score(kept[slot][0]):
                kept[slot][0] = cfg
            continue
        endpoint_key = cfg.dedup_key()
        if endpoint_key in seen_endpoint:
            stats["endpoint_removed"] += 1
            slot = seen_endpoint[endpoint_key]
            if _config_quality_score(cfg) > \
                    _config_quality_score(kept[slot][0]):
                kept[slot][0] = cfg  # keep best-formed copy, same slot
            # A later copy identical to the winner is a normalised
            # duplicate of that slot, not a new endpoint.
            seen_norm[norm_key] = slot
            continue
        seen_endpoint[endpoint_key] = len(kept)
        seen_norm[norm_key] = len(kept)
        kept.append([cfg, endpoint_key])

    out = []
    if max_per_host_port and int(max_per_host_port) > 0:
        # Plain-first within the cap: first-come selection let
        # curated-source Reality copies fill a host:port's slots
        # and dropped the plain copy of the same server arriving
        # from a lower-priority source. Keep the best copies per
        # host:port (quality, then input order = source priority
        # as prepare_prioritized sorted it), preserving the
        # survivors' input order.
        cap = int(max_per_host_port)
        by_host = {}
        for idx, (cfg, _key) in enumerate(kept):
            by_host.setdefault((norm_host(cfg.host), cfg.port),
                               []).append(idx)
        survivors = set()
        for idxs in by_host.values():
            if len(idxs) <= cap:
                survivors.update(idxs)
            else:
                ranked = sorted(
                    idxs,
                    key=lambda i: (-_config_quality_score(kept[i][0]), i))
                survivors.update(ranked[:cap])
        for idx, (cfg, _key) in enumerate(kept):
            if idx in survivors:
                out.append(cfg)
            else:
                stats["per_host_removed"] += 1
    else:
        out = [cfg for cfg, _key in kept]
    stats["output"] = len(out)
    stats["removed"] = stats["input"] - stats["output"]
    stats["per_protocol"] = dict(sorted(Counter(
        cfg.protocol for cfg in out).items()))
    return out, stats


def dedup_configs(configs, max_per_host_port=0):
    """Drop duplicates aggressively (see dedup_configs_with_stats)."""
    unique, _stats = dedup_configs_with_stats(
        configs, max_per_host_port=max_per_host_port)
    return unique


def prepare_configs(links, max_per_host_port=0, log=lambda msg: None):
    """Parse + aggressively dedup fetched links BEFORE any test.

    Returns (configs, stats) where stats carries fetched/parsed counts
    plus the dedup breakdown, so the GUI/log/funnel can show exactly
    how many duplicates were removed before testing started.
    """
    parsed, unparsed = [], 0
    for link in links or []:
        cfg = parse_config(link)
        if cfg:
            parsed.append(cfg)
        else:
            unparsed += 1
    unique, dedup_stats = dedup_configs_with_stats(
        parsed, max_per_host_port=max_per_host_port)
    stats = {"fetched": len(links or []), "parsed": len(parsed),
             "unparsed": unparsed}
    stats.update(dedup_stats)
    by_protocol = ", ".join("%s %d" % kv
                            for kv in stats["per_protocol"].items()) \
        or "none"
    log("Pre-scan list: %d fetched link(s) -> %d parsed -> %d after "
        "dedup (removed %d duplicate(s): %d exact, %d remark/param "
        "variants, %d same endpoint+credential, %d per-host cap). "
        "By protocol: %s. Testing starts now."
        % (stats["fetched"], stats["parsed"], stats["output"],
           stats["removed"], stats["exact_removed"],
           stats["normalized_removed"], stats["endpoint_removed"],
           stats["per_host_removed"], by_protocol))
    return unique, stats



# ---------------------------------------------------------------------------
# Fetching inputs (URLs, GitHub repos)
# ---------------------------------------------------------------------------

USER_AGENT = {"User-Agent": "MuseWarpHunter/9.0"}


def read_bounded(resp, deadline_ts, max_bytes):
    """Read a response body with a TOTAL deadline and byte cap.

    The socket timeout alone is per-recv: a slow-drip body (a byte
    every few seconds, up to the byte cap) could hold a fetch
    worker far past the scan fetch deadline, keep running in the
    background during later stages, and hang interpreter exit
    (executor threads are joined at shutdown) after the scan had
    already written its files. Chunked read1 + a clock check
    between chunks bounds the total; the socket timeout is also
    tightened to the remaining budget when reachable."""
    chunks, total = [], 0
    read_chunk = getattr(resp, "read1", None) or resp.read
    while total < max_bytes:
        remaining = deadline_ts - time.time()
        if remaining <= 0:
            raise TimeoutError("fetch total deadline exceeded")
        try:
            sock = resp.fp.raw._sock
            sock.settimeout(max(0.1, remaining))
        except Exception:
            pass
        chunk = read_chunk(min(64 * 1024, max_bytes - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total >= max_bytes:
        # Never silently truncate a source: one extra byte means
        # configs would be dropped, so fail loudly instead.
        try:
            extra = read_chunk(1)
        except Exception:
            extra = b""
        if extra:
            raise ValueError(
                "response exceeds %d-byte fetch cap" % max_bytes)
    if time.time() > deadline_ts:
        raise TimeoutError("fetch total deadline exceeded")
    return b"".join(chunks)


def fetch_text(url, timeout=10, max_bytes=128 * 1024 * 1024,
               opener=None):
    """Fetch text with `timeout` as a TOTAL budget (connect +
    body), not a per-recv socket timeout. 128MB is far above
    any current source (largest ~16MB, 2026-12-29 audit) and
    read_bounded raises rather than silently truncating."""
    if timeout is None or timeout <= 0:
        raise TimeoutError("fetch total deadline exceeded")
    req = urllib.request.Request(url, headers=USER_AGENT)
    open_fn = opener or urllib.request.urlopen
    deadline_ts = time.time() + timeout
    with open_fn(req, timeout=timeout) as resp:
        return read_bounded(resp, deadline_ts, max_bytes).decode(
            "utf-8", "replace")


def _github_repo_parts(url):
    m = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)", url.strip())
    if not m:
        return None
    return m.group(1), m.group(2).removesuffix(".git")


def fetch_github_repo_links(url, log=lambda msg: None, timeout=10):
    """Discover .txt files in a GitHub repo via the git-trees API and
    collect config links from them."""
    parts = _github_repo_parts(url)
    if not parts:
        return []
    owner, repo = parts
    links = []
    for branch in ("main", "master"):
        api = ("https://api.github.com/repos/%s/%s/git/trees/%s?recursive=1"
               % (owner, repo, branch))
        try:
            tree = json.loads(fetch_text(api, timeout=timeout))
        except Exception:
            continue
        paths = [item["path"] for item in tree.get("tree", [])
                 if item.get("type") == "blob"
                 and item.get("path", "").lower().endswith(".txt")]
        log("GitHub repo %s/%s: %d .txt file(s) on %s"
            % (owner, repo, len(paths), branch))
        def _fetch_path(path):
            raw_url = ("https://raw.githubusercontent.com/%s/%s/%s/%s"
                       % (owner, repo, branch, urllib.parse.quote(path)))
            try:
                return decode_subscription(fetch_text(raw_url, timeout))
            except Exception as exc:
                log("  skip %s (%s)" % (path, exc))
                return []
        with ThreadPoolExecutor(max_workers=16) as pool:
            for found in pool.map(_fetch_path, paths):
                links.extend(found)
        if paths:
            break
    return links


def collect_links(lines, log=lambda msg: None, max_workers=16,
                  timeout=20):
    """Turn user input lines into config links, fetching URLs in parallel.

    Each line may be a config link, a subscription URL, a GitHub repo URL,
    or a raw/blob GitHub file URL. Order of lines is preserved.
    """
    jobs = []  # (index, kind, payload)
    results = {}
    for idx, raw_line in enumerate(lines):
        line = raw_line.strip()
        if not line:
            continue
        scheme = line.split("://", 1)[0].lower() if "://" in line else ""
        if scheme in SUPPORTED_SCHEMES:
            results[idx] = [line]
        elif scheme in ("http", "https"):
            jobs.append((idx, line))
        else:
            results[idx] = decode_subscription(line)

    def fetch_one(line):
        # Log host only: subscription URLs often carry a token in
        # path/query, and scan logs are not a safe place for it.
        _host = urllib.parse.urlsplit(line).netloc or "?"
        if _github_repo_parts(line) and "/blob/" not in line \
                and "raw.githubusercontent.com" not in line:
            log("Fetching GitHub repo: %s" % _host)
            return fetch_github_repo_links(line, log=log,
                                           timeout=timeout)
        fetch_url = line
        if "github.com" in line and "/blob/" in line:
            fetch_url = line.replace("github.com", "raw.githubusercontent.com", 1) \
                            .replace("/blob/", "/", 1)
        log("Fetching subscription: %s" % _host)
        # One retry inside the same total budget: a transient
        # failure must not drop a whole source for this scan.
        budget_end = time.time() + timeout
        last_exc = None
        for attempt in range(2):
            remaining = budget_end - time.time()
            if remaining <= 0:
                break
            try:
                found = decode_subscription(fetch_text(
                    fetch_url,
                    timeout=remaining if attempt else
                    max(1.0, remaining * 0.6)))
                log("  -> %d config(s)" % len(found))
                return found
            except Exception as exc:
                last_exc = exc
        log("  fetch failed: %s" % type(last_exc).__name__
            if last_exc else "  fetch failed: TimeoutError")
        return []

    if jobs:
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(jobs)))) as pool:
            for (idx, _line), found in zip(jobs, pool.map(lambda j: fetch_one(j[1]), jobs)):
                results[idx] = found
    links = []
    for idx in sorted(results):
        links.extend(results[idx])
    return links


# ---------------------------------------------------------------------------
# Subscription manager: add / discover / persist subscription links
# ---------------------------------------------------------------------------
#
# Van asked for a button so the app itself adds subscriptions from links he
# gives it. A pasted link may already be a subscription / GitHub repo / raw
# .txt / direct config link (added as-is), or an ordinary web page (fetched
# once, then candidate subscription + config links are discovered inside it).
# Saved subscriptions persist in subscriptions.json and enabled ones are
# included in every scan.

# URL path/query fragments that strongly suggest a subscription endpoint.
_SUB_HINTS = ("sub", "subscribe", "subscription", "subscriptions")
# File extensions that are never a subscription/config source.
_JUNK_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
                    ".ico", ".css", ".js", ".woff", ".woff2", ".ttf",
                    ".mp4", ".mp3", ".zip", ".rar", ".pdf", ".exe")


def normalize_link(link):
    """Clean one pasted/discovered link; return '' if it is junk."""
    link = html.unescape(str(link or "")).strip()
    # Strip wrapping quotes/brackets and trailing sentence punctuation
    # from prose/HTML around a bare URL (repeat: '..."https://x".').
    for _ in range(3):
        cleaned = link.strip(" \t\r\n\"'<>[](){}").rstrip(".,;")
        if cleaned == link:
            break
        link = cleaned
    if not link or "://" not in link:
        return ""
    scheme = link.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_SCHEMES + ("http", "https"):
        return ""
    if scheme in ("http", "https"):
        parts = urllib.parse.urlsplit(link)
        if not parts.netloc or "." not in parts.netloc:
            return ""
        if parts.path.lower().endswith(_JUNK_EXTENSIONS):
            return ""
    return link


def classify_link(link):
    """Classify a link as config / subscription / github_repo / raw_file /
    web_page / invalid. Pure string logic (no network), so it is testable."""
    link = normalize_link(link)
    if not link:
        return "invalid"
    scheme = link.split("://", 1)[0].lower()
    if scheme in SUPPORTED_SCHEMES:
        return "config" if parse_config(link) else "invalid"
    parts = urllib.parse.urlsplit(link)
    host = parts.netloc.lower()
    path = parts.path or "/"
    low_path = path.lower()
    segments = [s for s in path.split("/") if s]

    if host in ("github.com", "www.github.com"):
        if len(segments) == 2:
            return "github_repo"
        if len(segments) >= 4 and segments[2] == "blob":
            return "raw_file"
        if len(segments) >= 4 and segments[2] in ("tree", "releases"):
            return "web_page"
        return "web_page"
    if host == "raw.githubusercontent.com":
        return "raw_file"
    if low_path.endswith((".txt", ".list")):
        return "raw_file"
    # Subscription-looking path/query: /sub, /subscribe, ?sub=..., /api/v1/sub
    haystack = re.split(r"[^a-z0-9]+", (low_path + "?" + parts.query.lower()))
    if any(token in _SUB_HINTS for token in haystack):
        return "subscription"
    if "config" in haystack and low_path.endswith((".txt", ".json", ".yaml",
                                                    ".yml")):
        return "subscription"
    return "web_page"


def extract_urls_from_text(text, base_url=None):
    """Extract http(s) URLs and config links from HTML or plain text.

    Handles href/src attributes (including relative links resolved against
    base_url), bare URLs in prose, and direct vless://-style config links.
    Deduped, order preserved, junk removed.
    """
    text = html.unescape(text or "")
    found, seen = [], set()

    def add(candidate):
        candidate = normalize_link(candidate)
        if candidate and candidate not in seen:
            seen.add(candidate)
            found.append(candidate)

    for match in re.finditer(
            r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", text,
            flags=re.IGNORECASE):
        href = match.group(1).strip()
        if href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        if base_url:
            href = urllib.parse.urljoin(base_url, href)
        add(href)
    for match in re.finditer(r"https?://[^\s\"'<>]+", text):
        add(match.group(0))
    for link in extract_links(text):
        add(link)
    return found


def discover_links_from_text(text, base_url=None):
    """Candidate subscription/config links inside a page or text blob.

    Keeps direct configs, subscription-looking URLs, raw .txt links and
    GitHub repo links; drops ordinary page links and junk. The page's own
    URL (base_url) is not returned as its own subscription.
    """
    base = normalize_link(base_url) if base_url else ""
    out = []
    for link in extract_urls_from_text(text, base_url=base_url):
        if link == base:
            continue
        if classify_link(link) in ("config", "subscription",
                                   "github_repo", "raw_file"):
            out.append(link)
    return out


def parse_input_links(text):
    """Split pasted text into candidate links (one per line, or bare URLs
    embedded in prose)."""
    links, seen = [], set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        candidates = [line] if " " not in line and "\t" not in line \
            else extract_urls_from_text(line)
        for candidate in candidates:
            candidate = normalize_link(candidate)
            if candidate and candidate not in seen:
                seen.add(candidate)
                links.append(candidate)
    return links


def discover_from_link(link, fetch=None, log=lambda msg: None):
    """Resolve one user-given link to subscription/config links to save.

    Direct subscription/repo/raw/config links are returned as-is. Ordinary
    web pages are fetched once and candidate links are discovered inside;
    if the page content itself is a subscription (config list / base64),
    the page URL itself is the subscription. Raises on fetch failure so
    the caller can report it per-link and continue with the rest.
    """
    fetch = fetch or fetch_text
    link = normalize_link(link)
    kind = classify_link(link)
    if kind == "invalid":
        return []
    if kind in ("config", "subscription", "github_repo", "raw_file"):
        return [link]
    # Ordinary web page: go look inside it. Log host only: the
    # URL path/query can carry a subscription token.
    log("Opening page to discover subscriptions: %s"
        % (urllib.parse.urlsplit(link).netloc or "?"))
    content = fetch(link)
    discovered = discover_links_from_text(content, base_url=link)
    if discovered:
        log("  -> discovered %d candidate link(s)" % len(discovered))
        return discovered
    if decode_subscription(content):
        log("  -> page itself is a subscription")
        return [link]
    log("  -> no subscription/config links found on that page")
    return []


def _subscription_entry(url, enabled=True):
    return {"url": url, "enabled": bool(enabled), "kind": classify_link(url)}


def merge_subscriptions(existing, new_links):
    """Merge new links into saved subscriptions.

    Returns (merged, added_urls, skipped_count). Duplicates (against the
    saved list or within new_links) and invalid links are skipped.
    """
    merged = list(existing or [])
    known = {entry["url"] for entry in merged}
    added, skipped = [], 0
    for link in new_links or []:
        link = normalize_link(link)
        if not link or classify_link(link) == "invalid" or link in known:
            skipped += 1
            continue
        merged.append(_subscription_entry(link))
        known.add(link)
        added.append(link)
    return merged, added, skipped



def add_preset_sources(existing, log=lambda msg: None):
    """Add all preset free-config sources to saved subscriptions.

    One-click logic behind the ⚡ button: Van's 15 subscription URLs, the
    verified extra sources and his 20 direct configs are merged in
    (deduped against what is already saved, enabled by default).
    Returns (merged, stats). No network access — fetching happens at scan.
    """
    links = all_preset_links()
    merged, added, skipped = merge_subscriptions(existing, links)
    stats = {"added": len(added), "added_urls": added,
             "skipped": skipped, "errors": 0,
             "preset_subs": len(PRESET_SOURCES),
             "extra_sources": len(EXTRA_FREE_SOURCES),
             "preset_configs": len(PRESET_CONFIGS),
             "total_presets": len(links)}
    log("Free config sources: %d preset link(s) "
        "(%d subs + %d extra sources + %d direct configs); "
        "%d added, %d skipped (already saved)."
        % (len(links), stats["preset_subs"], stats["extra_sources"],
           stats["preset_configs"], stats["added"], skipped))
    log("Note: " + FREE_SOURCES_SAFETY_NOTE)
    return merged, stats


def discover_and_add(input_links, existing, fetch=None,
                     log=lambda msg: None):
    """Discover subscriptions from user links and merge into existing.

    Returns (merged, stats) where stats has added/skipped/errors/discovered
    counts plus the added URLs. One bad link never stops the rest.
    """
    candidates, errors = [], 0
    links_in = list(input_links or [])
    def _one(link):
        try:
            return discover_from_link(link, fetch=fetch, log=log), None
        except Exception as exc:
            return [], exc
    if links_in:
        with ThreadPoolExecutor(max_workers=max(1, min(8, len(links_in)))) as pool:
            for link, (found, exc) in zip(links_in, pool.map(_one, links_in)):
                if exc is not None:
                    errors += 1
                    # Host + error class only: link/exc text can
                    # embed a token-bearing subscription URL.
                    log("  could not open %s (%s)"
                        % (urllib.parse.urlsplit(link).netloc or "?",
                           type(exc).__name__))
                candidates.extend(found)
    merged, added, skipped = merge_subscriptions(existing, candidates)
    stats = {"added": len(added), "added_urls": added,
             "skipped": skipped, "errors": errors,
             "discovered": len(candidates)}
    log("Subscriptions: %d added, %d skipped (duplicate/invalid), "
        "%d page(s) could not be opened."
        % (stats["added"], skipped, errors))
    return merged, stats


def enabled_subscription_links(subscriptions):
    return [entry["url"] for entry in subscriptions or []
            if entry.get("enabled", True)]


def set_subscription_enabled(subscriptions, url, enabled):
    out = []
    for entry in subscriptions or []:
        entry = dict(entry)
        if entry["url"] == url:
            entry["enabled"] = bool(enabled)
        out.append(entry)
    return out


def remove_subscriptions(subscriptions, urls):
    drop = set(urls or [])
    return [entry for entry in subscriptions or []
            if entry["url"] not in drop]


def default_subscriptions_path():
    """subscriptions.json next to the app; Documents fallback if the app
    folder is not writable (e.g. installed under Program Files)."""
    folder = app_dir()
    if os.access(folder, os.W_OK):
        return os.path.join(folder, "subscriptions.json")
    # Legacy folder name kept so saved subscriptions from v5 are reused.
    docs = os.path.join(os.path.expanduser("~"), "Documents",
                        "FreeNodeMuseFinder")
    return os.path.join(docs, "subscriptions.json")


def load_subscriptions(path=None):
    """Load saved subscriptions; tolerant of missing/corrupt files and of
    both a bare list and {"subscriptions": [...]} shapes."""
    path = path or default_subscriptions_path()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("subscriptions", [])
    entries, seen = [], set()
    for item in data if isinstance(data, list) else []:
        if isinstance(item, str):
            url, enabled = item, True
        elif isinstance(item, dict):
            url, enabled = item.get("url", ""), item.get("enabled", True)
        else:
            continue
        url = normalize_link(url)
        if not url or url in seen or classify_link(url) == "invalid":
            continue
        seen.add(url)
        entries.append(_subscription_entry(url, enabled))
    return entries


def save_subscriptions(subscriptions, path=None):
    """Persist subscriptions atomically. Returns the path actually used;
    falls back to Documents if the app folder turns out not writable."""
    payload = json.dumps({"subscriptions": list(subscriptions or [])},
                         ensure_ascii=False, indent=2)
    target = path or default_subscriptions_path()
    try:
        _atomic_write(target, payload)
        return target
    except OSError:
        if path:
            raise
        docs = os.path.join(os.path.expanduser("~"), "Documents",
                            "FreeNodeMuseFinder", "subscriptions.json")
        _atomic_write(docs, payload)
        return docs


# ---------------------------------------------------------------------------
# Stage 1a: TCP pre-check (funnel stage 1, first half)
# ---------------------------------------------------------------------------


_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()


def resolve_hosts(host):
    """Resolve host to its IPs once and cache them (success/failure).

    Hundreds of configs often share a handful of hosts; resolving per
    config was a major slowdown. Returns a tuple of IP strings,
    IPv4 first: getaddrinfo order is not reachability order, and
    taking only infos[0] discarded every domain config whose first
    answer was an unreachable IPv6 (or a dead A record) even when a
    later answer worked -- plain-domain configs, the scarcest and
    best shape for Iran, TCP-tested alive at 147/1823 (8%) in the
    2026-12-28 scan while bare-IP configs passed at 976/1413 (69%).
    """
    key = host.lower()
    with _DNS_LOCK:
        if key in _DNS_CACHE:
            return _DNS_CACHE[key]
    ips = []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        ordered = sorted(
            infos or [],
            key=lambda info: 0 if info[0] == socket.AF_INET else 1)
        for info in ordered:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        ips = []
    result = tuple(ips)
    with _DNS_LOCK:
        _DNS_CACHE[key] = result
    return result


def resolve_host(host):
    """First (IPv4-preferred) IP for host, or None. See resolve_hosts."""
    ips = resolve_hosts(host)
    return ips[0] if ips else None


def clear_dns_cache():
    with _DNS_LOCK:
        _DNS_CACHE.clear()


def tcp_check(host, port, timeout=2.0, resolver=None):
    """Return (ok, latency_ms), using the shared DNS cache.

    Tries each resolved IP (up to 4) until one connects; latency is
    the successful attempt's own connect time, not the cumulative
    time spent on dead answers before it. A custom resolver may
    return one IP string or an iterable of IPs.
    """
    resolved = (resolver or resolve_hosts)(host)
    if isinstance(resolved, str):
        ips = [resolved] if resolved else []
    else:
        ips = list(resolved or [])
    for ip in ips[:4]:
        start = time.time()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True, (time.time() - start) * 1000.0
        except Exception:
            continue
    return False, -1


# ---------------------------------------------------------------------------
# sing-box outbound building
# ---------------------------------------------------------------------------

# Transports sing-box supports in outbound "transport" blocks.
SUPPORTED_TRANSPORTS = ("tcp", "ws", "grpc", "httpupgrade", "http", "h2", "")


class UnsupportedConfig(Exception):
    pass


def _tls_block(server_name, insecure=False, alpn=None, reality=None, utls_fp=None):
    tls = {"enabled": True, "server_name": server_name or "",
           "insecure": bool(insecure)}
    if alpn:
        tls["alpn"] = [a.strip() for a in str(alpn).split(",") if a.strip()]
    if reality:
        tls["reality"] = reality
        tls["utls"] = {"enabled": True, "fingerprint": utls_fp or "chrome"}
    elif utls_fp:
        tls["utls"] = {"enabled": True, "fingerprint": utls_fp}
    return tls


def _transport_block(net, host_header, path, service_name):
    net = (net or "tcp").lower()
    if net in ("tcp", "raw", ""):
        return None
    if net == "ws":
        block = {"type": "ws", "path": path or "/"}
        if host_header:
            block["headers"] = {"Host": host_header}
        return block
    if net == "grpc":
        return {"type": "grpc", "service_name": service_name or path or ""}
    if net == "httpupgrade":
        block = {"type": "httpupgrade", "path": path or "/"}
        if host_header:
            block["host"] = host_header
        return block
    if net in ("http", "h2"):
        block = {"type": "http", "path": path or "/"}
        if host_header:
            block["host"] = [host_header]
        return block
    # xhttp / splithttp / kcp / quic etc. — sing-box cannot do these.
    raise UnsupportedConfig("transport '%s' not supported by sing-box" % net)


def _is_ip_host(host):
    try:
        ipaddress.ip_address(str(host or "").strip("[]"))
        return True
    except ValueError:
        return False


def _tls_insecure_param(params):
    return any(str(params.get(key, "")).lower() in ("1", "true")
               for key in ("allowinsecure", "insecure",
                           "skip-cert-verify", "skipcertverify"))


def _tls_server_name_and_insecure(cfg, explicit_sni, params):
    """(server_name, insecure) for a plain-TLS outbound.

    A bare-IP config with NO SNI is a proven working shape on the
    user's ISP, and real clients send no SNI for it. The tester
    used to fall back to server_name=<the IP literal> with strict
    certificate verification, which most such servers reject --
    plain_ip_no_sni configs tunnel-tested at ~1% while SS passed
    at ~34% (2026-12-27 funnel), starving the top-10 of the only
    shapes known to work in Iran. Send no SNI and skip cert
    verification for that shape (there is no name to verify
    against); explicit SNI keeps normal verification unless the
    config itself asks for insecure.
    """
    sni = str(explicit_sni or "").strip()
    if sni:
        return sni, _tls_insecure_param(params)
    if _is_ip_host(cfg.host):
        return "", True
    return cfg.host, _tls_insecure_param(params)


def build_outbound(cfg):
    """Build a sing-box outbound dict for one config.

    Raises UnsupportedConfig with a clear reason for things sing-box
    cannot run (e.g. xhttp transport), instead of failing silently.
    """
    p = cfg.params
    base = {"server": cfg.host, "server_port": cfg.port}

    if cfg.protocol == "vless":
        out = dict(base, type="vless", uuid=cfg.credential)
        flow = p.get("flow", "")
        if flow:
            out["flow"] = flow
        security = p.get("security", "").lower()
        if security == "reality":
            reality = {"enabled": True, "public_key": p.get("pbk", ""),
                       "short_id": p.get("sid", "")}
            out["tls"] = _tls_block(p.get("sni") or cfg.host,
                                    reality=reality, utls_fp=p.get("fp"))
        elif security == "tls":
            _sni, _insecure = _tls_server_name_and_insecure(
                cfg, p.get("sni"), p)
            out["tls"] = _tls_block(_sni, insecure=_insecure,
                                    alpn=p.get("alpn"), utls_fp=p.get("fp"))
        transport = _transport_block(p.get("type", "tcp"), p.get("host"),
                                     p.get("path"), p.get("servicename"))
        if transport:
            out["transport"] = transport
        return out

    if cfg.protocol == "vmess":
        d = cfg.vmess
        out = dict(base, type="vmess", uuid=cfg.credential,
                   security=d.get("scy") or "auto",
                   alter_id=int(d.get("aid") or 0))
        if str(d.get("tls", "")).lower() == "tls":
            _sni, _insecure = _tls_server_name_and_insecure(
                cfg, d.get("sni") or d.get("host"), {})
            out["tls"] = _tls_block(_sni, insecure=_insecure,
                                    alpn=d.get("alpn"))
        transport = _transport_block(d.get("net", "tcp"), d.get("host"),
                                     d.get("path"), d.get("path"))
        if transport:
            out["transport"] = transport
        return out

    if cfg.protocol == "trojan":
        out = dict(base, type="trojan", password=cfg.credential)
        _sni, _insecure = _tls_server_name_and_insecure(
            cfg, p.get("sni") or p.get("peer"), p)
        out["tls"] = _tls_block(_sni, insecure=_insecure,
                                alpn=p.get("alpn"), utls_fp=p.get("fp"))
        transport = _transport_block(p.get("type", "tcp"), p.get("host"),
                                     p.get("path"), p.get("servicename"))
        if transport:
            out["transport"] = transport
        return out

    if cfg.protocol == "ss":
        out = dict(base, type="shadowsocks",
                   method=p.get("method", ""), password=p.get("password", ""))
        plugin = p.get("plugin", "")
        if plugin:
            # e.g. plugin=v2ray-plugin;mode=websocket;host=... — pass through.
            name, _, opts = plugin.partition(";")
            out["plugin"] = name
            if opts:
                out["plugin_opts"] = opts
        return out

    if cfg.protocol == "hysteria2":
        out = dict(base, type="hysteria2", password=cfg.credential)
        _sni, _insecure = _tls_server_name_and_insecure(
            cfg, p.get("sni"), p)
        out["tls"] = _tls_block(_sni, insecure=_insecure,
                                alpn=p.get("alpn"))
        obfs = p.get("obfs", "")
        if obfs:
            out["obfs"] = {"type": obfs,
                           "password": p.get("obfs-password", "")}
        return out

    raise UnsupportedConfig("protocol '%s' not supported" % cfg.protocol)


def build_singbox_config(cfg, socks_port):
    config = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "socks-in",
                      "listen": "127.0.0.1", "listen_port": socks_port}],
        "route": {"final": "proxy"},
    }
    if cfg.protocol == "warp":
        # sing-box WireGuard is an endpoint (outbound form deprecated).
        config["endpoints"] = [build_warp_endpoint(cfg)]
    else:
        config["outbounds"] = [dict(build_outbound(cfg), tag="proxy")]
    return config


# ---------------------------------------------------------------------------
# Minimal SOCKS5 client (stdlib only)
# ---------------------------------------------------------------------------


def _recv_exact(sock, count):
    """Read exactly count bytes or raise ConnectionError (TCP recv may
    return short reads; the old code assumed one recv == one field)."""
    chunks = []
    remaining = count
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise ConnectionError("connection closed early")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def socks5_connect(socks_host, socks_port, dest_host, dest_port, timeout=10):
    """Open a TCP connection to dest through a SOCKS5 proxy. Returns socket.

    Destination is sent as a domain name (ATYP=3) so DNS resolves at the
    far end of the tunnel, not locally — important for bootstrap use.
    """
    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")  # version, 1 method, no-auth
        resp = _recv_exact(sock, 2)
        if resp[0] != 0x05 or resp[1] != 0x00:
            raise ConnectionError("SOCKS5 handshake failed")
        host_b = dest_host.encode("idna")
        request = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b \
            + dest_port.to_bytes(2, "big")
        sock.sendall(request)
        head = _recv_exact(sock, 4)
        if head[1] != 0x00:
            raise ConnectionError("SOCKS5 connect failed (code %s)" % head[1])
        atyp = head[3]
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x03:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        else:
            raise ConnectionError("SOCKS5 bad address type %s" % atyp)
        _recv_exact(sock, 2)  # bound port
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _parse_http_response(response):
    """Raw HTTP response bytes -> (status, headers_lower, body_bytes),
    de-chunked and gunzipped when the headers say so."""
    status = 0
    first = response.split(b"\r\n", 1)[0].decode("latin1", "replace")
    m = re.match(r"HTTP/\d\.\d\s+(\d+)", first)
    if m:
        status = int(m.group(1))
    head, _, body = response.partition(b"\r\n\r\n")
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.decode("latin1").strip().lower()] = \
                v.decode("latin1").strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body)
    if "gzip" in headers.get("content-encoding", "").lower():
        try:
            import gzip as _gzip
            body = _gzip.decompress(body)
        except Exception:
            pass
    return status, headers, body


def _read_http_response(sock, cap=2_000_000):
    chunks = []
    total = 0
    while True:
        data = sock.recv(65536)
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if total > cap:
            break
    return b"".join(chunks)


def http_post_via_socks(socks_port, host, path, body, headers=None,
                        timeout=25, _connect=None, _ssl_context=None):
    """HTTPS POST through a local SOCKS5 tunnel (stdlib socket + ssl).

    Used to register WARP through a working bootstrap config when the
    direct route to Cloudflare is filtered. Returns (status, body_bytes).
    _connect/_ssl_context are injectable for tests.
    """
    connect = _connect or socks5_connect
    raw = connect("127.0.0.1", socks_port, host, 443, timeout=timeout)
    try:
        ctx = _ssl_context or ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        lines = ["POST %s HTTP/1.1" % path, "Host: %s" % host]
        for key, value in (headers or {}).items():
            if key.lower() not in ("host", "content-length", "connection"):
                lines.append("%s: %s" % (key, value))
        lines.append("Content-Length: %d" % len(body))
        lines.append("Connection: close")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        sock.sendall(request)
        status, _headers, resp_body = _parse_http_response(
            _read_http_response(sock))
        return status, resp_body
    finally:
        try:
            raw.close()
        except Exception:
            pass


def http_get_via_socks(socks_port, host, path="/", use_tls=False, timeout=12):
    """HTTP GET through the tunnel. Returns (status, body_bytes)."""
    status, _headers, body = http_get_via_socks_full(
        socks_port, host, path, use_tls=use_tls, timeout=timeout)
    return status, body


def http_get_via_socks_full(socks_port, host, path="/", use_tls=False,
                            timeout=12):
    """HTTP GET through the tunnel, no redirect following, no credentials.
    Returns (status, headers_dict_lowercased, body_bytes)."""
    # Total deadline, not per-recv: a slow-drip response must
    # not hold a deep-test worker past its probe budget.
    deadline = time.monotonic() + max(0.1, float(timeout))
    raw = socks5_connect("127.0.0.1", socks_port, host,
                         443 if use_tls else 80, timeout=timeout)
    try:
        sock = raw
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        request = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n"
                   % (path, host, "MuseWarpHunter/9.0"))
        sock.sendall(request.encode())
        chunks = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP GET deadline exceeded")
            sock.settimeout(remaining)
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 2_000_000:
                break
        return _parse_http_response(b"".join(chunks))
    finally:
        try:
            raw.close()
        except Exception:
            pass


def http_download_via_socks(socks_port, host, path="/", use_tls=True,
                            timeout=12, max_bytes=1024 * 1024,
                            _connect=None, _ssl_context=None, _clock=None,
                            partial_on_timeout=False):
    """Download a bounded payload through SOCKS and measure throughput.

    Returns dict(status, bytes, seconds, mbps, ttfb_ms, timed_out).
    The timer starts before the SOCKS connect, so `seconds`/`mbps`
    include tunnel setup + TLS + TTFB (the delay a user feels), and
    `ttfb_ms` isolates that setup+first-byte delay. With
    partial_on_timeout, a download that stalls past `timeout`
    returns the bytes received so far instead of raising: a config
    delivering 1MB in 8s is a measured ~1Mbps, not "unknown" that
    ranking then treats as unproven-but-maybe-fast. This is a real
    measured download from the machine running the scan, through
    the tunnel; it is not the end user's ISP speed.
    """
    clock = _clock or time.time
    connect = _connect or socks5_connect
    started = clock()
    mono_started = time.monotonic()
    raw = None
    status = 0
    received = 0
    ttfb_ms = -1.0
    timed_out = False
    try:
        raw = connect("127.0.0.1", socks_port, host,
                      443 if use_tls else 80, timeout=timeout)
        sock = raw
        if use_tls:
            ctx = _ssl_context or ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        sock.settimeout(timeout)
        request = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                   "Accept: */*\r\nAccept-Encoding: identity\r\n"
                   "Connection: close\r\n\r\n"
                   % (path, host, "IranConfigScanner/1.0"))
        # Total download deadline, not a per-recv timeout: a
        # slow-drip server otherwise holds a speed worker (and
        # process exit) far past the scan deadline.
        _deadline = mono_started + max(0.1, float(timeout))
        def _recv(size):
            remaining = _deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("download deadline exceeded")
            sock.settimeout(remaining)
            return sock.recv(size)
        sock.sendall(request.encode())
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = _recv(65536)
            if not chunk:
                raise ConnectionError("connection closed before headers")
            buffer += chunk
            if len(buffer) > 262144:
                raise ConnectionError("HTTP headers too large")
        head, body = buffer.split(b"\r\n\r\n", 1)
        ttfb_ms = max(0.0, (clock() - started) * 1000.0)
        status_line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
        match = re.match(r"HTTP/\d\.\d\s+(\d+)", status_line)
        status = int(match.group(1)) if match else 0
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, _, value = line.partition(b":")
                headers[key.decode("latin1").strip().lower()] = \
                    value.decode("latin1").strip()
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        try:
            content_length = int(headers.get("content-length") or 0)
        except ValueError:
            content_length = 0
        target = min(max_bytes, content_length) if content_length else max_bytes
        pending = body
        if chunked:
            # Decode chunk framing incrementally. Stop as soon as the
            # bounded payload target is reached; no need to drain a
            # potentially huge response.
            while received < target:
                while b"\r\n" not in pending:
                    chunk = _recv(65536)
                    if not chunk:
                        pending = b""
                        break
                    pending += chunk
                if b"\r\n" not in pending:
                    break
                size_line, pending = pending.split(b"\r\n", 1)
                try:
                    size = int(size_line.split(b";")[0].strip() or b"0", 16)
                except ValueError:
                    raise ConnectionError("bad chunked response")
                if size == 0:
                    break
                while len(pending) < size + 2 and received + len(pending) < target:
                    chunk = _recv(65536)
                    if not chunk:
                        break
                    pending += chunk
                take = min(size, target - received, len(pending))
                received += take
                pending = pending[size + 2:] if len(pending) >= size + 2 else b""
                if take < size:
                    break
        else:
            received = min(len(pending), target)
            while received < target:
                chunk = _recv(min(65536, target - received))
                if not chunk:
                    break
                received += len(chunk)
        seconds = max(clock() - started, 0.001)
        mbps = (received * 8.0 / seconds / 1_000_000.0) if received else 0.0
        return {"status": status, "bytes": received,
                "seconds": seconds, "mbps": mbps,
                "ttfb_ms": ttfb_ms, "timed_out": False}
    except (TimeoutError, socket.timeout):
        if not partial_on_timeout:
            raise
        timed_out = True
        seconds = max(clock() - started, 0.001)
        mbps = (received * 8.0 / seconds / 1_000_000.0) if received else 0.0
        return {"status": status, "bytes": received,
                "seconds": seconds, "mbps": mbps,
                "ttfb_ms": ttfb_ms, "timed_out": timed_out}
    finally:
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass


def _dechunk(body):
    out, pos = b"", 0
    while pos < len(body):
        end = body.find(b"\r\n", pos)
        if end < 0:
            break
        try:
            size = int(body[pos:end].split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        out += body[end + 2:end + 2 + size]
        pos = end + 2 + size + 2
    return out


# ---------------------------------------------------------------------------
# Muse-usable criteria
# ---------------------------------------------------------------------------


def parse_countries(text):
    return {c.strip().upper()
            for c in re.split(r"[,\s]+", text or "") if c.strip()}


def parse_excluded_countries(text):
    return parse_countries(text)


def default_allowed_countries():
    return set(MUSE_LAUNCH_COUNTRIES)


def country_gate(country, allowed=None, excluded=None):
    """Strict launch-country gate. Returns (ok, reason).

    v3 only checked "not excluded", which marked non-launch countries
    (e.g. TR/GE) usable. Now the exit country must be IN the allowlist.
    """
    cc = (country or "").strip().upper()
    if allowed is None:
        allowed = default_allowed_countries()
    if excluded and cc in excluded:
        return False, "exit country %s is in excluded list" % cc
    if not cc:
        return False, "exit country unknown (not in Muse launch list)"
    if cc not in allowed:
        return False, ("exit country %s not in Muse launch list" % cc)
    return True, ""


# Body markers that suggest a region block / challenge page rather than
# the real app. Unauthenticated check only; never send credentials.
_REGION_MARKERS = (
    "not available in your country", "not available in your region",
    "isn't available in your", "is not available in your",
    "unavailable in your country", "unavailable in your region",
    "not supported in your country", "region is not supported",
    "something went wrong", "access denied", "verify you are human",
    "are you a robot", "captcha", "challenge-platform",
)


def _body_marker(body):
    text = (body or b"").decode("utf-8", "replace").lower()
    for marker in _REGION_MARKERS:
        if marker in text:
            return marker
    return ""


def evaluate_muse_endpoints(muse_status, muse_body=b"", auth_status=0,
                            auth_body=b""):
    """Judge real endpoint responses. Returns (ok, reason).

    Usable requires muse.ai 200 (or 3xx, e.g. redirect to auth) with no
    region/challenge marker, AND auth.meta.com reachable with a status
    that is not 403/451. This is much stricter than v3's "any HTTP reply".
    """
    if muse_status in (403, 451):
        return False, "muse.ai blocked (HTTP %d)" % muse_status
    marker = _body_marker(muse_body)
    if marker:
        return False, "muse.ai region/challenge marker: %r" % marker
    if not (muse_status == 200 or 300 <= muse_status < 400):
        return False, "muse.ai unexpected HTTP %s" % (muse_status or "none")
    if auth_status in (403, 451):
        return False, "auth.meta.com blocked (HTTP %d)" % auth_status
    marker = _body_marker(auth_body)
    if marker:
        return False, "auth.meta.com region/challenge marker: %r" % marker
    if not auth_status:
        return False, "auth.meta.com not reachable"
    return True, ""


# Org/ASN names that look like datacenter/hosting even when ip-api's
# hosting flag is false. Marking risky only (never a hard reject):
# false positives are possible, but free-list nodes are almost all
# datacenter IPs and those are exactly what gave Van IE/JP configs that
# were "usable" yet Muse said "something went wrong".
_HOSTING_ORG_KEYWORDS = (
    "hosting", "cloud", "datacenter", "data center", "vps", "server",
    "hetzner", "ovh", "digitalocean", "linode", "vultr", "amazon",
    "google cloud", "microsoft azure", "oracle", "alibaba", "tencent",
    "contabo", "leaseweb", "m247", "datacamp", "cloudflare", "choopa", "quadranet",
    "colocrossing", "psychz", "hostwinds", "greencloud", "racknerd",
    "buyvm", "frantech", "servarica", "webhosting", "dedicated",
)
SLOW_LATENCY_MS = 800


def asn_looks_hosting(*texts):
    """True if any org/ISP/ASN text contains a hosting keyword."""
    blob = " ".join(str(t or "") for t in texts).lower()
    return any(keyword in blob for keyword in _HOSTING_ORG_KEYWORDS)


def ip_relation(config, exit_ip):
    """'same' if exit IP equals the server host IP, else 'different'."""
    host = (getattr(config, "host", "") or "").strip().lower()
    exit_ip = (exit_ip or "").strip().lower()
    if not host or not exit_ip:
        return ""
    return "same" if host == exit_ip else "different"


def muse_risk_rating(result):
    """clean / risky-hosting-IP / risky-country-mismatch / risky-slow /
    endpoint-blocked. Only "clean" goes to Muse_Usable_Clean.txt."""
    if result.muse_status in (403, 451) or result.auth_status in (403, 451):
        return "endpoint-blocked"
    if getattr(result, "country_mismatch", False):
        return "risky-country-mismatch"
    if getattr(result, "ip_risky", False) or asn_looks_hosting(
            getattr(result, "ip_org", ""), getattr(result, "ip_asn", "")):
        return "risky-hosting-IP"
    if result.latency_ms and result.latency_ms > SLOW_LATENCY_MS:
        return "risky-slow"
    return "clean"


def is_clean_result(result):
    return bool(result.muse_usable) and \
        (result.muse_risk or muse_risk_rating(result)) == "clean"


def _server_header_summary(headers):
    """Compact Server/CDN fingerprint from response headers."""
    headers = headers or {}
    parts = []
    if headers.get("server"):
        parts.append(headers["server"])
    if headers.get("cf-ray"):
        parts.append("cloudflare")
    if headers.get("via"):
        parts.append("via " + headers["via"][:60])
    if headers.get("x-cache"):
        parts.append("x-cache " + headers["x-cache"][:40])
    return "; ".join(parts)


def is_muse_usable(tunnel_ok, muse_reachable, country, excluded=None,
                   allowed=None, auth_ok=True, ip_risky=False,
                   exclude_hosting=False, country_mismatch=False):
    """Strict usable = tunnel works + real muse.ai/auth endpoints OK +
    exit country IN the Muse launch allowlist (and not excluded)."""
    if not tunnel_ok or not muse_reachable or not auth_ok:
        return False
    ok, _ = country_gate(country, allowed=allowed, excluded=excluded)
    if not ok:
        return False
    if exclude_hosting and (ip_risky or country_mismatch):
        return False
    return True


# ---------------------------------------------------------------------------
# Tunnel tests through sing-box (funnel stages 1b and 3)
# ---------------------------------------------------------------------------


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TunnelTester:
    """Runs one sing-box process per config test, in funnel stages.

    Stage 1 (test_stage1): ONE lightweight request through the tunnel
    (single ip-api geo lookup) -> exit IP + country + latency. No
    muse.ai/auth tests, no second geo lookup.
    Stage 3 (test_stage3): only for stage-2 survivors (Muse launch
    country). Re-opens the tunnel for the muse.ai + auth.meta.com
    endpoint tests, the ipwho.is country cross-check and risk rating.
    """

    def __init__(self, core_path, timeout=6):
        self.core_path = core_path
        self.timeout = timeout
        self._procs = set()
        self._lock = threading.Lock()

    def kill_all(self):
        with self._lock:
            procs = list(self._procs)
        for proc in procs:
            try:
                proc.kill()
            except Exception:
                pass

    # -- core process plumbing -------------------------------------------
    def _start_core(self, cfg):
        """Start sing-box for cfg. Returns (proc, socks_port, tmp_path)
        or raises UnsupportedConfig / RuntimeError with a plain reason."""
        config = build_singbox_config(cfg, socks_port=0)  # port set below
        port = _free_port()
        config["inbounds"][0]["listen_port"] = port
        import tempfile
        fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix="singbox-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        creation = 0
        if os.name == "nt":
            creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen(
            [self.core_path, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=creation)
        with self._lock:
            self._procs.add(proc)
        deadline = time.time() + min(3.0, self.timeout)
        while time.time() < deadline:
            if proc.poll() is not None:
                self._stop_core(proc, tmp_path)
                raise RuntimeError("core exited (bad config?)")
            try:
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=0.2):
                    return proc, port, tmp_path
            except OSError:
                time.sleep(0.03)
        self._stop_core(proc, tmp_path)
        raise RuntimeError("core did not start in time")

    def _stop_core(self, proc, tmp_path):
        if proc is not None:
            with self._lock:
                self._procs.discard(proc)
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    # -- funnel stage 1: does it work at all? ----------------------------
    def test_stage1(self, cfg):
        """Lightweight working test: one geo lookup through the tunnel."""
        result = Result(config=cfg, stage=1)
        proc = tmp_path = None
        try:
            proc, port, tmp_path = self._start_core(cfg)
            start = time.time()
            info = self._exit_ip_info(port, cross_check=False)
            result.latency_ms = (time.time() - start) * 1000.0
            if not info.get("exit_ip"):
                result.reason = "tunnel failed (no exit IP) (stage 1)"
                return result
            result.tunnel_ok = True
            result.exit_ip = info["exit_ip"]
            result.country = info.get("country", "")
            result.ip_type = info.get("ip_type", "")
            result.ip_risky = bool(info.get("ip_risky"))
            result.ip_org = info.get("ip_org", "")
            result.ip_asn = info.get("ip_asn", "")
            result.ip_relation = ip_relation(cfg, result.exit_ip)
            # country_mismatch is a stage-3 cross-check; not known yet.
            result.country_mismatch = bool(info.get("country_mismatch"))
            result.reason = "working (stage 1): exit %s (%s)" % (
                result.exit_ip, result.country or "?")
            return result
        except UnsupportedConfig as exc:
            result.reason = "%s (stage 1)" % exc
            return result
        except Exception as exc:
            result.reason = "tunnel test error: %s (stage 1)" % exc
            return result
        finally:
            self._stop_core(proc, tmp_path)

    def measure_speed(self, result, host="speed.cloudflare.com",
                      path=None,
                      max_bytes=1024 * 1024, timeout=12):
        """Measure bounded download throughput through this tunnel.

        Mutates result.speed_* and returns result. A stall past
        `timeout` still yields a measured partial rate (bytes over
        the full window), so slow configs are proven slow instead
        of "failed/unknown". A response that closes after a tiny
        body is NOT a speed: at least 128KB (or the whole target
        when smaller) must arrive, else a 10KB burst in 10ms would
        rank as fast. Failure never invents a number and does not
        erase the earlier tunnel evidence.
        """
        proc = tmp_path = None
        result.speed_mbps = -1
        result.speed_bytes = 0
        result.speed_seconds = 0
        result.speed_status = "failed"
        result.speed_capped = False
        if path is None:
            path = "/__down?bytes=%d" % int(max_bytes)
        try:
            proc, port, tmp_path = self._start_core(result.config)
            measured = http_download_via_socks(
                port, host, path, use_tls=True, timeout=timeout,
                max_bytes=max_bytes, partial_on_timeout=True)
            result.speed_bytes = int(measured["bytes"])
            result.speed_seconds = float(measured["seconds"])
            if measured.get("ttfb_ms", -1) >= 0:
                result.ttfb_ms = float(measured["ttfb_ms"])
                if getattr(result, "delay_ms", -1) < 0:
                    result.delay_ms = result.ttfb_ms
            min_bytes = min(int(max_bytes), 128 * 1024)
            if (measured["status"] != 200
                    or measured["bytes"] < min_bytes):
                return result
            (result.speed_mbps,
             result.speed_capped) = clamp_reported_mbps(
                 measured["mbps"])
            result.speed_status = "ok"
            return result
        except Exception:
            return result
        finally:
            self._stop_core(proc, tmp_path)

    def measure_usability(self, result, max_bytes=10 * 1024 * 1024,
                          timeout=8, probe_timeout=6):
        """Real-usability test in ONE core session.

        Order matters: YouTube + general-HTTPS generate_204 first
        (their full request time is the "real delay" a user sees,
        cold tunnel included), then a sustained download of up to
        `max_bytes` in a `timeout`-second window. Fast configs
        finish the whole payload; slow ones return a partial rate
        over the full window instead of timing out into "unknown"
        (the old 3MB/10s test did exactly that below ~2.4Mbps, so
        proven-slow configs kept their inflated burst speed).
        256KB bursts proved meaningless (configs pinged but
        YouTube never loaded, speeds collapsed)."""
        proc = tmp_path = None
        result.sustained_mbps = -1
        result.sustained_bytes = 0
        result.sustained_seconds = 0
        result.sustained_capped = False
        result.youtube_ok = False
        result.youtube_status = 0
        result.https_ok = False
        result.youtube_ms = -1
        result.https_ms = -1
        # "running", not preset "failed": a stage-deadline
        # snapshot used to count in-flight youtube_ok=True
        # against deep_tested=usability-ok only, giving
        # deep_youtube_ok (60) > deep_tested (52) in the funnel.
        # Attempted-but-unfinished is its own state; the funnel
        # counts attempted as the denominator.
        result.deep_attempted = True
        result.usability_status = "running"
        try:
            proc, port, tmp_path = self._start_core(result.config)
            delays = []
            for host, path, attr in (
                    ("www.youtube.com", "/generate_204", "youtube"),
                    ("www.google.com", "/generate_204", "https")):
                started = time.time()
                try:
                    status, _h, _b = http_get_via_socks_full(
                        port, host, path, use_tls=True,
                        timeout=probe_timeout)
                except Exception:
                    status = 0
                elapsed_ms = (time.time() - started) * 1000.0
                ok = status in (200, 204, 301, 302)
                if attr == "youtube":
                    result.youtube_status = int(status or 0)
                    result.youtube_ok = ok
                    if ok:
                        result.youtube_ms = elapsed_ms
                else:
                    result.https_ok = ok
                    if ok:
                        result.https_ms = elapsed_ms
                if ok:
                    delays.append(elapsed_ms)
            if delays:
                # Median of the successful probes (mean of two):
                # one lucky 204 must not hide a slow tunnel.
                delays.sort()
                mid = len(delays) // 2
                result.delay_ms = (delays[mid] if len(delays) % 2
                                   else (delays[mid - 1]
                                         + delays[mid]) / 2.0)
            try:
                measured = http_download_via_socks(
                    port, "speed.cloudflare.com",
                    "/__down?bytes=%d" % max_bytes, use_tls=True,
                    timeout=timeout, max_bytes=max_bytes,
                    partial_on_timeout=True)
                if measured.get("ttfb_ms", -1) >= 0:
                    result.ttfb_ms = float(measured["ttfb_ms"])
                    if not delays:
                        result.delay_ms = result.ttfb_ms
                # At least 256KB must arrive for a sustained rate;
                # less is a broken/stalling tunnel, not a speed.
                if (measured["status"] == 200
                        and measured["bytes"] >= min(
                            int(max_bytes), 256 * 1024)):
                    result.sustained_bytes = int(measured["bytes"])
                    result.sustained_seconds = float(
                        measured["seconds"])
                    (result.sustained_mbps,
                     result.sustained_capped) = clamp_reported_mbps(
                         measured["mbps"])
            except Exception:
                pass
            if result.sustained_mbps >= 0:
                result.usability_status = "ok"
                # Sustained figure replaces the burst figure as the
                # speed of record for ranking/display.
                result.speed_mbps = result.sustained_mbps
                result.speed_capped = result.sustained_capped
                result.speed_bytes = result.sustained_bytes
                result.speed_seconds = result.sustained_seconds
                result.speed_status = "ok"
            elif delays:
                # Probes answered but the sustained download did
                # not deliver: that IS a usability result (weak),
                # not unknown. Ranking sinks it via band/score.
                result.usability_status = "ok"
                result.sustained_mbps = 0.0
                result.sustained_capped = False
                result.speed_mbps = 0.0
                result.speed_capped = False
                result.speed_status = "ok"
            else:
                # Completed attempt, no probe answered and no
                # sustained download: a real failure result.
                result.usability_status = "failed"
            return result
        except Exception:
            result.usability_status = "failed"
            return result
        finally:
            self._stop_core(proc, tmp_path)

    # -- legacy funnel stage 3: does it work for Muse? ------------------
    def test_stage3(self, result, excluded_countries=None,
                    allowed_countries=None, exclude_hosting=False):
        """Endpoint + cross-check tests for ONE stage-2 survivor.

        Mutates and returns the stage-1 Result. Only ever called for
        working, deduped, Muse-country configs — that is the funnel.
        """
        cfg = result.config
        result.stage = 3
        if exclude_hosting and result.ip_risky:
            # Known datacenter/proxy IP + clean-only mode: don't waste a
            # core start + endpoint tests on a config that cannot be
            # recommended. It stays visible with its risk reason.
            result.muse_ok = False
            result.muse_usable = False
            result.muse_risk = muse_risk_rating(result)
            result.endpoint_note = "endpoint not tested (risky IP excluded)"
            result.reason = (
                "excluded by 'Exclude hosting/proxy IPs' (%s%s) — "
                "risky datacenter IPs usually give 'something went "
                "wrong' in Muse (stage 3)"
                % (result.ip_type or "unknown",
                   ("; org: " + result.ip_org) if result.ip_org else ""))
            return result
        proc = tmp_path = None
        try:
            proc, port, tmp_path = self._start_core(cfg)
            # Second geo source, only now: country cross-check.
            self._country_crosscheck(port, result)
            muse_body = auth_body = b""
            try:
                result.muse_status, muse_headers, muse_body = \
                    http_get_via_socks_full(
                        port, MUSE_HOST, "/", use_tls=True,
                        timeout=self.timeout)
                result.muse_server = _server_header_summary(muse_headers)
            except Exception as exc:
                result.muse_ok = False
                result.muse_usable = False
                result.reason = "muse.ai check failed: %s (stage 3)" % exc
                result.muse_risk = muse_risk_rating(result)
                return result
            try:
                result.auth_status, auth_headers, auth_body = \
                    http_get_via_socks_full(
                        port, AUTH_HOST, "/", use_tls=True,
                        timeout=self.timeout)
                result.auth_server = _server_header_summary(auth_headers)
            except Exception:
                result.auth_status = 0
            endpoints_ok, endpoint_reason = evaluate_muse_endpoints(
                result.muse_status, muse_body,
                result.auth_status, auth_body)
            result.muse_ok = endpoints_ok
            result.muse_usable = is_muse_usable(
                result.tunnel_ok, endpoints_ok, result.country,
                excluded=excluded_countries, allowed=allowed_countries,
                auth_ok=endpoints_ok, ip_risky=result.ip_risky,
                exclude_hosting=exclude_hosting,
                country_mismatch=result.country_mismatch)
            result.muse_risk = muse_risk_rating(result)
            result.endpoint_note = (
                "endpoint reachable, login not proven"
                if endpoints_ok else endpoint_reason)
            in_note = " (IN: iPhone/WhatsApp only)" \
                if result.country == "IN" else ""
            if result.muse_usable:
                if result.muse_risk != "clean":
                    result.reason = (
                        "usable but %s (%s%s) — may trigger "
                        "'something went wrong'; muse.ai %d, auth %d; "
                        "endpoint reachable, login not proven%s "
                        "(stage 3)"
                        % (result.muse_risk,
                           result.ip_type or "unknown",
                           ", country mismatch" if result.country_mismatch
                           else "", result.muse_status,
                           result.auth_status, in_note))
                else:
                    result.reason = (
                        "clean candidate: muse.ai %d, auth %d, %s IP; "
                        "endpoint reachable, login not proven%s "
                        "(stage 3)"
                        % (result.muse_status, result.auth_status,
                           result.ip_type or "unknown", in_note))
            elif endpoints_ok and exclude_hosting and (
                    result.ip_risky or result.country_mismatch):
                result.reason = (
                    "excluded by 'Exclude hosting/proxy IPs' "
                    "(%s%s) (stage 3)" % (result.ip_type or "unknown",
                                          ", country mismatch"
                                          if result.country_mismatch
                                          else ""))
            else:
                result.reason = "%s (stage 3)" % (
                    endpoint_reason or "not usable for Muse")
            return result
        except UnsupportedConfig as exc:
            result.muse_usable = False
            result.reason = "%s (stage 3)" % exc
            return result
        except Exception as exc:
            result.muse_usable = False
            result.reason = "Muse test error: %s (stage 3)" % exc
            result.muse_risk = muse_risk_rating(result)
            return result
        finally:
            self._stop_core(proc, tmp_path)

    def test(self, cfg, excluded_countries=None, allowed_countries=None,
             exclude_hosting=False):
        """Full single-config pipeline (stage 1 -> 2 -> 3), kept for
        compatibility. The Scanner uses the staged methods directly so
        stage 3 only runs for funnel survivors."""
        result = self.test_stage1(cfg)
        if not result.tunnel_ok:
            return result
        gate_ok, gate_reason = country_gate(
            result.country, allowed=allowed_countries,
            excluded=excluded_countries)
        if not gate_ok:
            result.stage = 2
            result.muse_ok = False
            result.muse_usable = False
            result.reason = "%s (stage 2)" % gate_reason
            result.muse_risk = muse_risk_rating(result)
            return result
        return self.test_stage3(result, excluded_countries,
                                allowed_countries, exclude_hosting)

    def _country_crosscheck(self, socks_port, result):
        """Stage 3 only: ipwho.is country vs the stage-1 ip-api country."""
        try:
            _st, body = http_get_via_socks(
                socks_port, "ipwho.is", "/", use_tls=True,
                timeout=max(2.0, self.timeout - 2))
            data = json.loads(body.decode("utf-8", "replace"))
            if data.get("success"):
                cc2 = (data.get("country_code") or "").upper()
                if cc2 and result.country and \
                        cc2 != result.country.upper():
                    result.country_mismatch = True
                conn = data.get("connection") or {}
                if not result.ip_org:
                    result.ip_org = conn.get("org") or conn.get("isp") or ""
                if not result.ip_asn:
                    result.ip_asn = " ".join(
                        str(conn.get(k) or "")
                        for k in ("asn", "isp")).strip()
                if asn_looks_hosting(result.ip_org, result.ip_asn):
                    result.ip_risky = True
                    if result.ip_type in ("", "residential", "unknown"):
                        result.ip_type = "hosting-asn"
        except Exception:
            pass
        return result.country_mismatch

    def _exit_ip_info(self, socks_port, cross_check=True):
        """Exit IP + country + IP-quality flags from ONE ip-api lookup.

        Stage 1 calls this with cross_check=False (single request, the
        whole point of the funnel). cross_check=True additionally queries
        ipwho.is and flags country mismatches (kept for compatibility;
        the Scanner does that in stage 3 via _country_crosscheck).
        """
        info = {"exit_ip": "", "country": "", "ip_type": "",
                "ip_risky": False, "country_mismatch": False,
                "ip_org": "", "ip_asn": ""}
        try:
            _st, body = http_get_via_socks(
                socks_port, "ip-api.com",
                "/json/?fields=status,countryCode,query,proxy,hosting,"
                "mobile,isp,org,as,asname",
                use_tls=False, timeout=max(2.0, self.timeout - 1))
            data = json.loads(body.decode("utf-8", "replace"))
            if data.get("status") == "success":
                info["exit_ip"] = data.get("query", "")
                info["country"] = data.get("countryCode", "")
                info["ip_org"] = data.get("org") or data.get("isp") or ""
                info["ip_asn"] = " ".join(
                    str(data.get(k) or "") for k in ("as", "asname")).strip()
                flags = []
                if data.get("hosting"):
                    flags.append("hosting")
                if data.get("proxy"):
                    flags.append("proxy")
                if data.get("mobile"):
                    flags.append("mobile")
                asn_hosting = asn_looks_hosting(
                    info["ip_org"], data.get("isp"), info["ip_asn"])
                if asn_hosting and not flags:
                    flags.append("hosting-asn")
                info["ip_type"] = "+".join(flags) if flags else "residential"
                info["ip_risky"] = bool(data.get("hosting")
                                        or data.get("proxy")
                                        or asn_hosting)
        except Exception:
            pass
        if not cross_check:
            return info
        # Cross-check (or fallback) with ipwho.is.
        try:
            _st, body = http_get_via_socks(
                socks_port, "ipwho.is", "/", use_tls=True,
                timeout=max(2.0, self.timeout - 2))
            data = json.loads(body.decode("utf-8", "replace"))
            if data.get("success"):
                cc2 = data.get("country_code", "")
                if not info["exit_ip"]:
                    info["exit_ip"] = data.get("ip", "")
                    info["country"] = cc2
                    info["ip_type"] = info["ip_type"] or "unknown"
                elif cc2 and info["country"] and \
                        cc2.upper() != info["country"].upper():
                    info["country_mismatch"] = True
        except Exception:
            pass
        return info

    def _exit_ip_country(self, socks_port):
        info = self._exit_ip_info(socks_port, cross_check=False)
        return info.get("exit_ip", ""), info.get("country", "")


# ---------------------------------------------------------------------------
# Cloudflare WARP (free) — one-click button, wgcf-style registration
# ---------------------------------------------------------------------------
# Registers ONE free WARP device account through Cloudflare's client API
# (the same flow wgcf uses), caches it in warp.json in the output folder
# and reuses it on later clicks — registrations are never spammed. The
# resulting WireGuard config is tested through the same sing-box pipeline
# as every other config and exported as warp.conf + WARP_v2rayN.json.
# Honest limits: the WARP exit country is whatever Cloudflare location is
# nearest (from Iran often TR/AE/DE/...), which may NOT be a Muse launch
# country, and the exit IP belongs to Cloudflare's ASN, which may still
# be flagged as hosting. Endpoint reachable != login proven, as always.
# The registration API is Cloudflare's own app API, not a public API: it
# can change or answer 429 (rate limit / fingerprint checks). Constants
# below mirror current wgcf; if registration starts failing with 429,
# wait and retry later instead of hammering it.

# Registration endpoints, tried in order on direct retries. The second
# is the older wgcf API path on the same host (no other public hostname
# is known for this app API).
WARP_API_URLS = (
    "https://api.cloudflareclient.com/v0a5641/reg",
    "https://api.cloudflareclient.com/v0a2158/reg",
)
WARP_API_URL = WARP_API_URLS[0]
# Manual workaround when every automatic route to Cloudflare fails
# (e.g. TLS handshake timeout on a filtered direct connection).
WARP_MANUAL_WORKAROUND = (
    "Turn ON a working config in v2rayN with TUN + Global routing, "
    "then click \u2601 Add WARP again \u2014 registration will go "
    "through that tunnel. Then turn it off and import "
    "WARP_v2rayN.json. / \u06cc\u06a9 \u06a9\u0627\u0646\u0641\u06cc\u06af "
    "\u0633\u0627\u0644\u0645 \u0631\u0627 \u062f\u0631 v2rayN \u0628\u0627 "
    "TUN \u0648 Routing=Global \u0631\u0648\u0634\u0646 \u06a9\u0646\u060c "
    "\u0628\u0639\u062f \u062f\u0648\u0628\u0627\u0631\u0647 \u062f\u06a9\u0645\u0647 "
    "Add WARP \u0631\u0627 \u0628\u0632\u0646 \u062a\u0627 \u062b\u0628\u062a\u200c\u0646\u0627\u0645 "
    "\u0627\u0632 \u062f\u0627\u062e\u0644 \u0647\u0645\u0627\u0646 \u062a\u0648\u0646\u0644 "
    "\u0627\u0646\u062c\u0627\u0645 \u0634\u0648\u062f\u061b \u0628\u0639\u062f "
    "\u062e\u0627\u0645\u0648\u0634\u0634 \u06a9\u0646 \u0648 "
    "WARP_v2rayN.json \u0631\u0627 \u0627\u06cc\u0645\u067e\u0648\u0631\u062a \u06a9\u0646.")
WARP_USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
WARP_CLIENT_VERSION = "a-6.38.9-5641"
WARP_DEFAULT_ENDPOINT = ("engage.cloudflareclient.com", 2408)
# Alternate WARP endpoints tried (in order) if the default does not
# answer: known Cloudflare WARP anycast addresses + the other ports the
# registration response advertises (2408/500/1701/4500).
WARP_ALTERNATE_ENDPOINTS = (
    ("162.159.192.1", 2408),
    ("162.159.193.1", 2408),
    ("188.114.96.1", 2408),
    ("engage.cloudflareclient.com", 500),
    ("engage.cloudflareclient.com", 1701),
    ("engage.cloudflareclient.com", 4500),
)
WARP_MTU = 1280
WARP_CACHE_NAME = "warp.json"


class WarpError(Exception):
    """WARP registration/export problem with a user-ready message."""


class WarpRateLimited(WarpError):
    """HTTP 429 from Cloudflare: stop the whole chain, do not retry
    through other routes (that would just hammer the API)."""


# --- X25519 (RFC 7748), pure Python, stdlib only -------------------------
# Minimal Montgomery-ladder implementation written for this program so no
# pip package is needed to generate a WireGuard keypair. Verified against
# the RFC 7748 test vectors in the unit tests. Speed is irrelevant here
# (one keypair per registration, cached afterwards).

_X25519_P = 2 ** 255 - 19
_X25519_A24 = 121665  # (486662 - 2) / 4


def x25519(scalar_bytes, u_bytes):
    """X25519(scalar, u-coordinate) -> 32 bytes, per RFC 7748."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    k = bytearray(scalar_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    scalar = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    p = _X25519_P
    for t in range(254, -1, -1):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + _X25519_A24 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, p - 2, p) % p
    return result.to_bytes(32, "little")


def generate_wireguard_keypair(randbytes=None):
    """(private_key_b64, public_key_b64) for WireGuard/WARP."""
    randbytes = randbytes or os.urandom
    private = bytearray(randbytes(32))
    private[0] &= 248
    private[31] &= 127
    private[31] |= 64
    public = x25519(bytes(private), (9).to_bytes(32, "little"))
    return (base64.b64encode(bytes(private)).decode(),
            base64.b64encode(public).decode())


def warp_reserved_bytes(client_id_b64):
    """client_id (base64, 3 bytes) -> reserved [b0, b1, b2] for WARP."""
    try:
        raw = base64.b64decode(client_id_b64 or "")
    except Exception:
        return []
    if len(raw) < 3:
        return []
    return [raw[0], raw[1], raw[2]]


def parse_warp_registration(data, private_key_b64, public_key_b64):
    """Cloudflare /reg JSON -> warp account dict. Raises WarpError."""
    try:
        config = data["config"]
        peer = config["peers"][0]
        addresses = config["interface"]["addresses"]
        endpoint_host = (peer.get("endpoint") or {}).get("host") or ""
        host, _, port = endpoint_host.rpartition(":")
        account = {
            "private_key": private_key_b64,
            "public_key": public_key_b64,
            "peer_public_key": peer["public_key"],
            "client_id": config.get("client_id", ""),
            "address_v4": addresses["v4"],
            "address_v6": addresses.get("v6", ""),
            "endpoint_host": host or WARP_DEFAULT_ENDPOINT[0],
            "endpoint_port": int(port) if port.isdigit()
                             else WARP_DEFAULT_ENDPOINT[1],
            "device_id": data.get("id", ""),
            "token": data.get("token", ""),
            "account_type": (data.get("account") or {}).get(
                "account_type", "free"),
        }
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise WarpError("Unexpected WARP registration response (%s). "
                        "Cloudflare may have changed its API."
                        % exc.__class__.__name__)
    account["reserved"] = warp_reserved_bytes(account["client_id"])
    return account


def _warp_request(randbytes=None):
    """One keypair + payload + headers, reused across every fallback
    attempt of a single click so retries never mint extra keypairs."""
    private_key, public_key = generate_wireguard_keypair(randbytes)
    payload = {
        "fcm_token": "",
        "install_id": "",
        "key": public_key,
        "locale": "en_US",
        "model": "PC",
        "os_version": "",
        "serial_number": "",
        "tos": datetime.datetime.now(datetime.timezone.utc)
               .strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
    }
    headers = {
        "User-Agent": WARP_USER_AGENT,
        "CF-Client-Version": WARP_CLIENT_VERSION,
        "Content-Type": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
    }
    return (private_key, public_key,
            json.dumps(payload).encode("utf-8"), headers)


def _warp_account_from_response(status, raw, private_key, public_key):
    """(status, body) -> account dict. Raises WarpRateLimited on 429,
    WarpError on other HTTP/parse failures."""
    if status == 429:
        raise WarpRateLimited(
            "Cloudflare rate-limited the WARP registration (HTTP 429). "
            "This happens when too many registrations come from one IP "
            "or the request does not look like the official app. Do NOT "
            "keep clicking \u2014 wait a while (or try from another "
            "connection) and try once more. / \u06a9\u0644\u0627\u062f\u0641\u0644\u0631 "
            "\u0645\u0648\u0642\u062a\u0627\u064b \u062b\u0628\u062a\u200c\u0646\u0627\u0645 "
            "WARP \u0631\u0627 \u0645\u062d\u062f\u0648\u062f \u06a9\u0631\u062f\u0647 (429)\u061b "
            "\u067e\u0634\u062a \u0633\u0631 \u0647\u0645 \u062a\u0644\u0627\u0634 \u0646\u06a9\u0646\u060c "
            "\u06a9\u0645\u06cc \u0635\u0628\u0631 \u06a9\u0646.")
    if status not in (200, 201):
        raise WarpError(
            "WARP registration failed (HTTP %d). Cloudflare's app API "
            "may have changed; the free-config scan still works."
            % status)
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        raise WarpError("WARP registration returned unreadable data.")
    return parse_warp_registration(data, private_key, public_key)


def _warp_urllib_opener(timeout=20, proxy_url=None):
    """opener(url, body, headers) -> (status, raw) via urllib.

    proxy_url=None means a truly direct connection (empty ProxyHandler,
    ignoring env proxies \u2014 the system-proxy step is explicit in the
    fallback chain). With proxy_url, HTTPS goes through that proxy
    (CONNECT tunnel for http proxies)."""
    if proxy_url:
        handler = urllib.request.ProxyHandler(
            {"http": proxy_url, "https": proxy_url})
    else:
        handler = urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(handler)

    def _open(url, data, hdrs):
        req = urllib.request.Request(url, data=data, headers=hdrs,
                                     method="POST")
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    import gzip as _gzip
                    raw = _gzip.decompress(raw)
                return resp.status, raw
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() if hasattr(exc, "read") else b""

    return _open


def register_warp(opener=None, timeout=20, randbytes=None):
    """Register ONE free WARP device in a single attempt.
    opener(url, data, headers) -> (status, body_bytes) is injectable
    for tests; default is a direct urllib POST. Raises WarpError.
    The GUI uses register_warp_with_fallbacks() instead."""
    private_key, public_key, body, headers = _warp_request(randbytes)
    if opener is None:
        opener = _warp_urllib_opener(timeout=timeout)
    try:
        status, raw = opener(WARP_API_URL, body, headers)
    except Exception as exc:
        raise WarpError(
            "Could not reach Cloudflare to register WARP (%s). Check "
            "your connection and try again. / \u0627\u062a\u0635\u0627\u0644 "
            "\u0628\u0647 \u06a9\u0644\u0627\u062f\u0641\u0644\u0631 \u0628\u0631\u0627\u06cc "
            "\u0633\u0627\u062e\u062a WARP \u0628\u0631\u0642\u0631\u0627\u0631 \u0646\u0634\u062f." % exc)
    return _warp_account_from_response(status, raw, private_key, public_key)


def system_proxy_url(env=None, getproxies=None):
    """System HTTP(S) proxy from env vars or the OS setting, or None.

    urllib.request.getproxies() reads HTTP_PROXY/HTTPS_PROXY on all
    platforms and the Windows registry proxy (Internet Settings) on
    Windows, so a v2rayN 'set system proxy' is picked up too."""
    env = os.environ if env is None else env
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                "ALL_PROXY", "all_proxy"):
        value = (env.get(key) or "").strip()
        if value:
            return value if "://" in value else "http://" + value
    try:
        proxies = (getproxies or urllib.request.getproxies)() or {}
    except Exception:
        proxies = {}
    for key in ("https", "http", "all"):
        value = (proxies.get(key) or "").strip()
        if value:
            return value if "://" in value else "http://" + value
    return None


def _mask_proxy(proxy_url):
    """host:port only \u2014 never log proxy credentials."""
    try:
        parts = urllib.parse.urlsplit(proxy_url)
        if parts.hostname:
            return "%s:%s" % (parts.hostname, parts.port or 80)
    except Exception:
        pass
    return "system proxy"


# Output folders of previous versions, searched for working configs /
# a cached warp.json so v9 can bootstrap from a v8 scan without a
# re-scan (Van's All_Working.txt lives in the v8 output folder).
LEGACY_OUTPUT_DIR_NAMES = (
    "MuseCleanNodePicker_Output",   # v8
    "MuseFunnelScanner_Output",     # v7
    "V2Ray_Scanner_Output",         # v3-v6
)


def _legacy_output_dirs():
    docs = os.path.join(os.path.expanduser("~"), "Documents")
    return [os.path.join(docs, name) for name in LEGACY_OUTPUT_DIR_NAMES]


def _bootstrap_label(cfg, result=None, source=""):
    country = (result.country if result is not None else "") or "?"
    name = (cfg.name or "").strip()
    label = "%s %s %s" % (country, cfg.protocol, name or cfg.host)
    if source:
        label += " (from %s)" % source
    return label.strip()


def rank_bootstrap_results(results, allowed=None):
    """Working results ordered best-bootstrap-first: Muse-usable and
    clean exits first, then Muse-country, then any working config;
    lower latency wins inside each tier."""
    if allowed is None:
        allowed = default_allowed_countries()

    def key(res):
        return (
            0 if res.muse_usable else 1,
            0 if (res.country or "").upper() in allowed else 1,
            0 if (res.muse_risk == "clean"
                  or (res.tunnel_ok and not res.ip_risky)) else 1,
            res.latency_ms if res.latency_ms >= 0 else 1e9,
        )

    working = [r for r in (results or [])
               if r.tunnel_ok and r.config.protocol != "warp"
               and r.config.raw]
    return sorted(working, key=key)


def load_bootstrap_configs(output_dir, results=None, allowed=None,
                           limit=3, extra_dirs=None):
    """Up to `limit` (config, label) bootstrap candidates.

    Order: current scan results (ranked, clean/Muse-country first),
    then Muse_Usable_Clean.txt / Muse_Usable.txt / All_Working.txt in
    the output folder, then the same files in legacy version output
    folders. Deduped by endpoint+credential."""
    candidates = []
    seen = set()

    def add(cfg, label):
        if len(candidates) >= limit or cfg is None:
            return
        key = cfg.dedup_key()
        if key in seen or cfg.protocol == "warp":
            return
        seen.add(key)
        candidates.append((cfg, label))

    for res in rank_bootstrap_results(results, allowed=allowed):
        add(res.config, _bootstrap_label(res.config, res))
        if len(candidates) >= limit:
            return candidates
    dirs = [output_dir] + list(extra_dirs
                               if extra_dirs is not None
                               else _legacy_output_dirs())
    for folder in dirs:
        if not folder:
            continue
        for filename in ("Muse_Usable_Clean.txt", "Muse_Usable.txt",
                         "All_Working.txt"):
            if len(candidates) >= limit:
                return candidates
            path = os.path.join(folder, filename)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            for link in decode_subscription(text):
                cfg = parse_config(link)
                if cfg:
                    add(cfg, _bootstrap_label(cfg, source=filename))
                if len(candidates) >= limit:
                    return candidates
    return candidates


def register_via_bootstrap(tester, cfg, body, headers, timeout=25):
    """POST the WARP registration through one working config: start
    sing-box with a local SOCKS5 inbound, register through it, always
    stop the core. Returns (status, raw)."""
    proc = tmp_path = None
    try:
        proc, port, tmp_path = tester._start_core(cfg)
        parts = urllib.parse.urlsplit(WARP_API_URL)
        return http_post_via_socks(port, parts.hostname, parts.path,
                                   body, headers, timeout=timeout)
    finally:
        tester._stop_core(proc, tmp_path)


def register_warp_with_fallbacks(log=lambda msg: None, timeout=20,
                                 randbytes=None, direct_opener=None,
                                 proxy_opener=None, proxy_url="auto",
                                 bootstrap_attempts=None,
                                 sleep=time.sleep, retries=2,
                                 backoff=(2, 5)):
    """Register WARP with a fallback chain. Returns (account, via).

    Order (each attempt logged, one keypair/payload reused, stops at
    the first success, HTTP 429 stops everything immediately):
      a. direct, `retries` retries with backoff (last retry uses the
         alternate API path);
      b. system proxy, if one is set;
      c. bootstrap through working configs (bootstrap_attempts is a
         list of (label, fn(body, headers) -> (status, raw)));
      d. WarpError with the manual v2rayN TUN workaround.
    """
    private_key, public_key, body, headers = _warp_request(randbytes)
    errors = []

    def attempt(label, fn):
        log("WARP: trying registration via %s ..." % label)
        try:
            status, raw = fn()
            account = _warp_account_from_response(
                status, raw, private_key, public_key)
        except WarpRateLimited:
            raise
        except Exception as exc:
            errors.append("%s: %s" % (label, exc))
            log("WARP: %s failed (%s)." % (label, exc))
            return None
        log("WARP: registered via %s." % label)
        return account

    # a. direct with retries
    direct = direct_opener or _warp_urllib_opener(timeout=timeout)
    for i in range(retries + 1):
        url = WARP_API_URLS[min(i, len(WARP_API_URLS) - 1)] \
            if i == retries else WARP_API_URL
        label = "direct connection" + (
            "" if i == 0 else " (retry %d%s)" % (
                i, ", alternate API path" if url != WARP_API_URL else ""))
        account = attempt(label, lambda url=url: direct(url, body, headers))
        if account is not None:
            return account, label
        if i < retries:
            delay = backoff[min(i, len(backoff) - 1)] if backoff else 0
            if delay:
                log("WARP: waiting %ss before retry..." % delay)
                sleep(delay)

    # b. system proxy
    proxy = system_proxy_url() if proxy_url == "auto" else proxy_url
    if proxy or proxy_opener is not None:
        label = "system proxy %s" % _mask_proxy(proxy or "")
        opener = proxy_opener or _warp_urllib_opener(
            timeout=timeout, proxy_url=proxy)
        account = attempt(label,
                          lambda: opener(WARP_API_URL, body, headers))
        if account is not None:
            return account, label
    else:
        log("WARP: no system proxy set, skipping that route.")

    # c. bootstrap through working configs
    attempts = list(bootstrap_attempts or [])
    if not attempts:
        log("WARP: no working config available for bootstrap "
            "(run a scan first, or use the manual workaround below).")
    for label, fn in attempts[:3]:
        full_label = "bootstrap config %s" % label
        account = attempt(full_label, lambda fn=fn: fn(body, headers))
        if account is not None:
            return account, full_label

    # d. everything failed
    raise WarpError(
        "Could not reach Cloudflare to register WARP by any route "
        "(%s). The direct connection is probably filtered. %s"
        % ("; ".join(errors) or "no route available",
           WARP_MANUAL_WORKAROUND))


def warp_cache_path(output_dir):
    return os.path.join(output_dir, WARP_CACHE_NAME)


def load_warp_cache(path):
    """Cached warp account dict or None (missing/corrupt/incomplete)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            account = json.load(fh)
    except Exception:
        return None
    needed = ("private_key", "peer_public_key", "address_v4")
    if not isinstance(account, dict) or not all(
            account.get(k) for k in needed):
        return None
    account.setdefault("reserved",
                       warp_reserved_bytes(account.get("client_id", "")))
    account.setdefault("endpoint_host", WARP_DEFAULT_ENDPOINT[0])
    account.setdefault("endpoint_port", WARP_DEFAULT_ENDPOINT[1])
    return account


def save_warp_cache(path, account):
    _atomic_write(path, json.dumps(account, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)  # contains the WARP private key
    except OSError:
        pass


def get_or_register_warp(output_dir, force_new=False, opener=None,
                         log=lambda msg: None, bootstrap_attempts=None,
                         core_path=None, results=None,
                         allowed_countries=None, tunnel_timeout=6,
                         sleep=time.sleep):
    """Reuse cached WARP account; register only when there is none
    (or force_new from Settings). Registration uses the fallback
    chain (direct retries -> system proxy -> bootstrap through a
    working config) unless an opener is injected (tests).
    Returns (account, reused_bool)."""
    path = warp_cache_path(output_dir)
    if not force_new:
        cached = load_warp_cache(path)
        if cached:
            log("WARP: reusing cached account from %s (no new "
                "registration)." % path)
            return cached, True
        # Account cached by a previous version in its output folder?
        for folder in _legacy_output_dirs():
            legacy = load_warp_cache(warp_cache_path(folder))
            if legacy:
                save_warp_cache(path, legacy)
                log("WARP: reusing cached account from previous "
                    "version (%s), copied to %s (no new registration)."
                    % (warp_cache_path(folder), path))
                return legacy, True
    log("WARP: registering one free Cloudflare WARP account...")
    if opener is not None:
        account = register_warp(opener=opener)
        via = "direct connection"
    else:
        attempts = bootstrap_attempts
        if attempts is None:
            attempts = []
            if core_path:
                candidates = load_bootstrap_configs(
                    output_dir, results=results,
                    allowed=allowed_countries, limit=3)
                if candidates:
                    tester = TunnelTester(
                        core_path, timeout=max(10, tunnel_timeout))
                    for cfg, label in candidates:
                        attempts.append((
                            label,
                            lambda body, headers, cfg=cfg:
                                register_via_bootstrap(
                                    tester, cfg, body, headers)))
                    log("WARP: %d working config(s) ready as bootstrap "
                        "route if direct registration fails."
                        % len(attempts))
            else:
                log("WARP: no sing-box core, so bootstrap through a "
                    "working config is unavailable.")
        account, via = register_warp_with_fallbacks(
            log=log, bootstrap_attempts=attempts, sleep=sleep)
    account["registered_via"] = via
    account["created"] = datetime.datetime.now().astimezone() \
        .isoformat(timespec="seconds")
    save_warp_cache(path, account)
    log("WARP: account registered via %s and cached in %s \u2014 later "
        "clicks reuse it. Keep that file private (it holds the WARP "
        "key)." % (via, path))
    return account, False


def warp_config(account, endpoint=None):
    """A Config (protocol 'warp') so WARP runs through the same
    sing-box test pipeline and result table as every other config."""
    host, port = endpoint or (account.get("endpoint_host")
                              or WARP_DEFAULT_ENDPOINT[0],
                              int(account.get("endpoint_port")
                                  or WARP_DEFAULT_ENDPOINT[1]))
    return Config(
        raw="",  # no share link exists for WARP; files are exported
        protocol="warp",
        host=host,
        port=port,
        name="Cloudflare WARP (free)",
        credential="",
        params={
            "private_key": account["private_key"],
            "peer_public_key": account["peer_public_key"],
            "address_v4": account["address_v4"],
            "address_v6": account.get("address_v6", ""),
            "reserved": list(account.get("reserved") or []),
            "mtu": WARP_MTU,
        })


def build_warp_endpoint(cfg):
    """sing-box WireGuard endpoint dict for a warp Config."""
    p = cfg.params
    addresses = [p["address_v4"] + "/32"]
    if p.get("address_v6"):
        addresses.append(p["address_v6"] + "/128")
    peer = {"address": cfg.host, "port": cfg.port,
            "public_key": p["peer_public_key"],
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": 25}
    if p.get("reserved"):
        peer["reserved"] = list(p["reserved"])
    return {"type": "wireguard", "tag": "proxy",
            "mtu": int(p.get("mtu") or WARP_MTU),
            "address": addresses,
            "private_key": p["private_key"],
            "peers": [peer]}


def warp_conf_text(account, endpoint=None):
    """Standard WireGuard .conf (WireGuard app / wg-quick / manual
    import). Note: plain WireGuard apps cannot set WARP 'reserved'
    bytes; the conf still usually connects, reserved is in the JSON."""
    host, port = endpoint or (account.get("endpoint_host")
                              or WARP_DEFAULT_ENDPOINT[0],
                              int(account.get("endpoint_port")
                                  or WARP_DEFAULT_ENDPOINT[1]))
    address = account["address_v4"] + "/32"
    if account.get("address_v6"):
        address += ", " + account["address_v6"] + "/128"
    lines = [
        "# Cloudflare WARP (free) — generated by " + APP_NAME,
        "# Reserved bytes (for Xray/sing-box): %s"
        % (account.get("reserved") or []),
        "[Interface]",
        "PrivateKey = " + account["private_key"],
        "Address = " + address,
        "DNS = 1.1.1.1, 1.0.0.1",
        "MTU = %d" % WARP_MTU,
        "",
        "[Peer]",
        "PublicKey = " + account["peer_public_key"],
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = %s:%d" % (host, port),
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def warp_v2rayn_json(account, endpoint=None):
    """Full Xray-style config JSON with a WireGuard outbound, for
    v2rayN custom-config import (Servers -> Add custom config /
    import from file, depending on version)."""
    host, port = endpoint or (account.get("endpoint_host")
                              or WARP_DEFAULT_ENDPOINT[0],
                              int(account.get("endpoint_port")
                                  or WARP_DEFAULT_ENDPOINT[1]))
    addresses = [account["address_v4"] + "/32"]
    if account.get("address_v6"):
        addresses.append(account["address_v6"] + "/128")
    settings = {
        "secretKey": account["private_key"],
        "address": addresses,
        "peers": [{
            "publicKey": account["peer_public_key"],
            "endpoint": "%s:%d" % (host, port),
            "allowedIPs": ["0.0.0.0/0", "::/0"],
        }],
        "mtu": WARP_MTU,
    }
    if account.get("reserved"):
        settings["reserved"] = list(account["reserved"])
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks", "port": 10808, "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": True},
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls"]},
        }],
        "outbounds": [{
            "tag": "WARP", "protocol": "wireguard",
            "settings": settings,
        }],
        "remarks": "Cloudflare WARP (free) - " + APP_NAME,
    }


def export_warp_files(account, output_dir, endpoint=None):
    """Write warp.conf + WARP_v2rayN.json; returns their paths."""
    conf_path = os.path.join(output_dir, "warp.conf")
    json_path = os.path.join(output_dir, "WARP_v2rayN.json")
    _atomic_write(conf_path, warp_conf_text(account, endpoint))
    _atomic_write(json_path,
                  json.dumps(warp_v2rayn_json(account, endpoint),
                             indent=2) + "\n")
    for path in (conf_path, json_path):
        try:
            os.chmod(path, 0o600)  # contain the WARP private key
        except OSError:
            pass
    return conf_path, json_path


def warp_report_section(account, result=None):
    """REPORT.txt section for WARP (separately noted, honest labels)."""
    lines = ["", "Cloudflare WARP (free) / وارپ رایگان کلادفلر:",
             "  endpoint: %s:%s  files: warp.conf, WARP_v2rayN.json, "
             "warp.json (cached account — keep private)"
             % (account.get("endpoint_host"), account.get("endpoint_port"))]
    if result is None:
        lines.append("  not tested yet (no sing-box core?).")
        return "\n".join(lines) + "\n"
    lines.append(
        "  tested: exit %s (%s) %.0fms muse.ai %s auth %s risk=%s "
        "usable=%s" % (result.exit_ip or "-", result.country or "-",
                       result.latency_ms if result.latency_ms >= 0 else -1,
                       result.muse_status or "-", result.auth_status or "-",
                       result.muse_risk or muse_risk_rating(result),
                       result.muse_usable))
    lines.append("  %s" % result.reason)
    lines.append(
        "  WARP exit country is the nearest Cloudflare location and "
        "the IP is Cloudflare ASN — it may be outside the Muse "
        "allowlist or flagged as hosting. Endpoint reachable, login "
        "not proven.")
    return "\n".join(lines) + "\n"


def test_warp(tester, account, allowed_countries=None,
              excluded_countries=None, log=lambda msg: None):
    """Test WARP through the same pipeline; alternate endpoints on
    failure. Endpoint tests run even if the exit country is outside
    the Muse allowlist, so the report can say so with evidence."""
    endpoints = [(account.get("endpoint_host")
                  or WARP_DEFAULT_ENDPOINT[0],
                  int(account.get("endpoint_port")
                      or WARP_DEFAULT_ENDPOINT[1]))]
    for ep in WARP_ALTERNATE_ENDPOINTS:
        if ep not in endpoints:
            endpoints.append(ep)
    result = None
    for host, port in endpoints[:5]:
        cfg = warp_config(account, endpoint=(host, port))
        log("WARP: testing endpoint %s:%d ..." % (host, port))
        result = tester.test_stage1(cfg)
        if result.tunnel_ok:
            break
        log("WARP: %s:%d did not answer (%s); trying next endpoint."
            % (host, port, result.reason))
    if result is None or not result.tunnel_ok:
        if result is not None:
            result.reason = ("WARP tunnel did not come up on any tried "
                             "endpoint — UDP may be blocked/filtered on "
                             "this connection. Files are still exported "
                             "for v2rayN. (%s)" % result.reason)
            result.muse_risk = muse_risk_rating(result)
        return result
    # Stage 3 regardless of country gate / hosting flag: honest evidence.
    result = tester.test_stage3(
        result, excluded_countries=excluded_countries,
        allowed_countries=allowed_countries, exclude_hosting=False)
    gate_ok, gate_reason = country_gate(
        result.country, allowed=allowed_countries,
        excluded=excluded_countries)
    if not gate_ok:
        result.muse_usable = False
        result.reason = ("WARP exit country %s is NOT in the Muse "
                         "launch allowlist (%s) — Muse will likely "
                         "refuse sign-in from here even though the "
                         "tunnel works. muse.ai %d, auth %d; endpoint "
                         "reachable, login not proven."
                         % (result.country or "?", gate_reason,
                            result.muse_status, result.auth_status))
    else:
        result.reason = ("WARP (Cloudflare ASN): " + result.reason
                         + " Cloudflare IPs may still be flagged at "
                           "sign-in; login not proven.")
    return result




# ---------------------------------------------------------------------------
# Export (live, atomic)
# ---------------------------------------------------------------------------


def default_output_dir():
    docs = os.path.join(os.path.expanduser("~"), "Documents")
    return os.path.join(docs, "MuseWarpHunter_Output")


def _atomic_write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.replace(tmp, path)


def dedup_by_exit_ip(results, prefer_first=False, max_per_exit=1):
    """At most `max_per_exit` results per exit IP (tunnel-verified
    only). Results without an exit IP are dropped, as before.

    Default keeps the lowest-latency copy. With prefer_first the
    first copies in input order win, for callers that already
    sorted plain-first: lowest-latency alone silently replaced a
    plain config with a faster Reality/WS copy on the same exit.
    max_per_exit=2 keeps one backup credential per exit for the
    speed/deep pool (the shown lists still dedupe to one server);
    collapsing every shared exit to a single credential meant one
    overloaded/dead-in-Iran copy hid working alternatives.
    """
    cap = max(1, int(max_per_exit or 1))
    if prefer_first or cap > 1:
        kept, counts = [], {}
        ordered = list(results)
        if not prefer_first:
            ordered.sort(key=lambda r: (
                r.latency_ms if r.latency_ms >= 0 else float("inf")))
        for res in ordered:
            if not res.tunnel_ok or not res.exit_ip:
                continue
            if counts.get(res.exit_ip, 0) >= cap:
                continue
            counts[res.exit_ip] = counts.get(res.exit_ip, 0) + 1
            kept.append(res)
        return kept
    best = {}
    for res in results:
        if not res.tunnel_ok or not res.exit_ip:
            continue
        current = best.get(res.exit_ip)
        if current is None:
            best[res.exit_ip] = res
        else:
            lat = res.latency_ms if res.latency_ms >= 0 else float("inf")
            cur = current.latency_ms if current.latency_ms >= 0 \
                else float("inf")
            if lat < cur:
                best[res.exit_ip] = res
    return list(best.values())


def usable_sort_key(res):
    """Cleanest Muse-usable first, then latency. Hosting/proxy and
    country-mismatch IPs sink below clean IPs even if faster."""
    risk = getattr(res, "muse_risk", "") or muse_risk_rating(res)
    rank = {"clean": 0, "risky-slow": 1, "risky-hosting-IP": 2,
            "risky-country-mismatch": 3,
            "endpoint-blocked": 4}.get(risk, 2)
    return (rank, res.latency_ms if res.latency_ms >= 0 else 1e9)


TROUBLESHOOTING_CHECKLIST = """\
Troubleshooting / عیب‌یابی (v2rayN on Windows):
[ ] v2rayN: enable TUN mode (Settings -> TUN mode settings; run v2rayN
    as administrator if TUN fails to start). TUN mode in v2rayN را
    روشن کن (اگر لازم بود با Run as administrator).
[ ] v2rayN routing: set Global (not bypass-mainland / rule mode that
    may bypass muse.ai or auth.meta.com). حالت مسیریابی را Global بگذار.
[ ] DNS through the tunnel: enable sniffing / remote DNS in v2rayN so
    DNS does not leak outside the tunnel.
[ ] Disable IPv6 or make sure there is no IPv6 leak outside the tunnel.
[ ] Connect first, then clear muse.ai cookies and sign in again;
    keep the same exit country/IP consistently.
[ ] Account region / app-store region can still block Muse even with a
    good IP; the scanner cannot prove login (endpoint reachable,
    login not proven).
[ ] Try Muse_Usable_Clean.txt first. Risky datacenter/hosting IPs
    usually give "something went wrong" in Muse even when the
    muse.ai homepage loads (200) — homepage reachable is not login.
"""


def build_report(results, funnel=None):
    """Human-readable REPORT.txt note for the output folder.

    Persian+English plain text: funnel counts, top clean candidates
    with metadata + raw config lines, risky warning, and the v2rayN
    troubleshooting checklist. Importable txt files stay comment-free.
    """
    funnel = dict(funnel or {})
    verified = dedup_by_exit_ip(results)
    # Iran/speed scanner: working tunnel is the gate. Muse endpoint
    # and launch-country fields are legacy metadata only and do not
    # decide inclusion or ordering here.
    muse = sorted(verified, key=lambda r: (
        -(r.speed_mbps if r.speed_mbps >= 0 else -1),
        r.latency_ms if r.latency_ms >= 0 else 1e9))
    clean = [r for r in muse if getattr(r, "speed_status", "") == "ok"]
    risky = [r for r in muse if getattr(r, "speed_status", "") != "ok"]
    working = funnel.get("working",
                         len([r for r in results if r.tunnel_ok]))
    lines = []
    lines.append("%s — scan report / گزارش اسکن" % APP_NAME)
    lines.append("Date: %s" % datetime.datetime.now().astimezone()
                 .isoformat(timespec="seconds"))
    lines.append("")
    lines.append("Funnel / قیف:")
    lines.append("  fetched links: %s" % funnel.get("fetched", "-"))
    lines.append("  parsed configs: %s" % funnel.get("parsed", "-"))
    lines.append("  after pre-scan dedup: %s (duplicates removed: %s)"
                 % (funnel.get("after_dedup", funnel.get("total", "-")),
                    funnel.get("duplicates_removed", "-")))
    if funnel.get("per_protocol"):
        lines.append("  by protocol after dedup: %s" % ", ".join(
            "%s %s" % kv for kv in funnel["per_protocol"].items()))
    lines.append("  stage 1 working: %s" % working)
    lines.append("  stage 2 in Muse countries: %s"
                 % funnel.get("muse_country", "-"))
    lines.append("  stage 3 usable: %d (clean: %d, risky: %d)"
                 % (len(muse), len(clean), len(risky)))
    lines.append("")
    if clean:
        lines.append("Try Muse_Usable_Clean.txt first / اول فایل Clean "
                     "را امتحان کن.")
    elif risky:
        lines.append(
            "WARNING: no clean config found in this scan. All %d "
            "usable config(s) are risky (hosting/proxy/datacenter or "
            "similar) IPs and usually give 'something went wrong' in "
            "Muse. Scan again, add more sources, or keep hunting for "
            "clean IPs." % len(risky))
        lines.append(
            "هشدار: هیچ کانفیگ تمیزی پیدا نشد؛ همه usableها آی‌پی "
            "پرریسک دیتاسنتری‌اند و معمولاً در Muse خطای "
            "something went wrong می‌دهند.")
    else:
        lines.append(
            "No Muse-usable config found in this scan. / هیچ کانفیگ "
            "قابل استفاده‌ای برای Muse پیدا نشد. Scan again or add "
            "more sources.")
    lines.append("")
    lines.append("Top clean usable configs (best candidates):")
    if not clean:
        lines.append("  (none / هیچ‌کدام)")
    for i, res in enumerate(clean[:20], 1):
        lines.append(
            "%d. %s %s:%s -> %s (%s) %.0fms risk=%s ip_type=%s org=%s"
            % (i, res.config.protocol, res.config.host, res.config.port,
               res.exit_ip or "-", res.country or "-",
               res.latency_ms if res.latency_ms >= 0 else -1,
               res.muse_risk or muse_risk_rating(res),
               res.ip_type or "-", res.ip_org or "-"))
        lines.append("   %s" % res.config.raw)
    if risky:
        lines.append("")
        lines.append("Risky usable configs (last resort only; in "
                     "Muse_Usable.txt, NOT in Clean): %d" % len(risky))
        for i, res in enumerate(risky[:10], 1):
            lines.append(
                "%d. %s %s:%s -> %s (%s) %.0fms risk=%s org=%s"
                % (i, res.config.protocol, res.config.host,
                   res.config.port, res.exit_ip or "-",
                   res.country or "-",
                   res.latency_ms if res.latency_ms >= 0 else -1,
                   res.muse_risk or muse_risk_rating(res),
                   res.ip_org or "-"))
            lines.append("   %s" % res.config.raw)
    lines.append("")
    lines.append("Why 'usable' can still fail: muse.ai homepage 200 "
                 "does not prove login works; region/account/IP-"
                 "reputation blocks appear at sign-in. Endpoint "
                 "reachable, login not proven.")
    lines.append("")
    lines.append(TROUBLESHOOTING_CHECKLIST)
    return "\n".join(lines) + "\n"


def _warp_result_from_summary(summary):
    cfg = Config(raw="", protocol="warp",
                 host=summary.get("endpoint_host", ""), port=int(
                     summary.get("endpoint_port") or 2408),
                 name="Cloudflare WARP (free)")
    result = Result(config=cfg, tunnel_ok=bool(summary.get("exit_ip")),
                    exit_ip=summary.get("exit_ip", ""),
                    country=summary.get("country", ""),
                    latency_ms=summary.get("latency_ms", -1),
                    muse_usable=bool(summary.get("muse_usable")),
                    muse_status=summary.get("muse_status", 0),
                    auth_status=summary.get("auth_status", 0),
                    muse_risk=summary.get("muse_risk", ""),
                    reason=summary.get("reason", ""))
    return result

def export_results(results, output_dir, funnel=None):
    """Write Muse_Usable.txt / Muse_Usable_Clean.txt / All_Working.txt /
    By_Country/<CC>.txt / results.csv / REPORT.txt. Importable links
    untouched and comment-free; usable sorted cleanest-first."""
    verified = dedup_by_exit_ip(results)
    verified.sort(key=lambda r: (
        -(r.speed_mbps if r.speed_mbps >= 0 else -1),
        r.latency_ms if r.latency_ms >= 0 else 1e9))
    muse = list(verified)
    muse_clean = [r for r in muse if getattr(r, "speed_status", "") == "ok"]

    _atomic_write(os.path.join(output_dir, "Iran_Working_By_Speed.txt"),
                  "".join(r.config.raw + "\n" for r in muse
                          if r.config.raw))
    _atomic_write(os.path.join(output_dir, "Muse_Usable.txt"),
                  "".join(r.config.raw + "\n" for r in muse
                          if r.config.raw))
    _atomic_write(os.path.join(output_dir, "Muse_Usable_Clean.txt"),
                  "".join(r.config.raw + "\n" for r in muse_clean
                          if r.config.raw))
    _atomic_write(os.path.join(output_dir, "All_Working.txt"),
                  "".join(r.config.raw + "\n" for r in verified
                          if r.config.raw))

    by_country = {}
    for res in verified:
        # Country comes from a geo lookup over plain HTTP through
        # the tested tunnel; never let it become a path component
        # unsanitised ("../../x" would write outside output_dir).
        cc = str(res.country or "").strip().upper()
        if cc == "UK":
            cc = "GB"
        if len(cc) != 2 or not cc.isalpha():
            cc = "UNKNOWN"
        by_country.setdefault(cc, []).append(res)
    for country, items in by_country.items():
        _atomic_write(os.path.join(output_dir, "By_Country",
                                   "%s.txt" % country),
                      "".join(r.config.raw + "\n" for r in items
                              if r.config.raw))

    csv_path = os.path.join(output_dir, "results.csv")
    os.makedirs(output_dir, exist_ok=True)
    tmp = csv_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["protocol", "host", "port", "name", "exit_ip",
                         "country", "latency_ms", "muse_ok", "muse_usable",
                         "muse_status", "auth_status", "ip_type",
                         "ip_org", "ip_asn", "ip_relation", "muse_server",
                         "auth_server", "endpoint_note",
                         "muse_risk", "country_mismatch", "stage",
                         "speed_mbps", "speed_bytes", "speed_seconds",
                         "speed_status", "reason", "config"])
        for res in sorted(results, key=lambda r: (r.latency_ms < 0,
                                                  r.latency_ms)):
            cfg = res.config
            writer.writerow([cfg.protocol, cfg.host, cfg.port, cfg.name,
                             res.exit_ip, res.country,
                             ("%.0f" % res.latency_ms)
                             if res.latency_ms >= 0 else "",
                             res.muse_ok, res.muse_usable,
                             res.muse_status, res.auth_status, res.ip_type,
                             res.ip_org, res.ip_asn, res.ip_relation,
                             res.muse_server, res.auth_server,
                             res.endpoint_note,
                             res.muse_risk or muse_risk_rating(res),
                             res.country_mismatch, res.stage,
                             ("%.3f" % res.speed_mbps)
                             if res.speed_mbps >= 0 else "",
                             res.speed_bytes,
                             ("%.3f" % res.speed_seconds)
                             if res.speed_seconds else "",
                             res.speed_status, res.reason, cfg.raw])
    os.replace(tmp, csv_path)
    report = build_report(results, funnel=funnel)
    warp_results = [r for r in results if r.config.protocol == "warp"]
    cached_warp = load_warp_cache(warp_cache_path(output_dir))
    if warp_results and cached_warp:
        report += warp_report_section(cached_warp, warp_results[0])
    elif cached_warp and cached_warp.get("last_test"):
        report += warp_report_section(
            cached_warp,
            _warp_result_from_summary(cached_warp["last_test"]))
    _atomic_write(os.path.join(output_dir, "REPORT.txt"), report)
    return {"verified": len(verified), "muse_usable": len(muse),
            "clean": len(muse_clean),
            "risky": len(muse) - len(muse_clean)}


# ---------------------------------------------------------------------------
# sing-box core discovery / download
# ---------------------------------------------------------------------------
# Since v6: sing-box ships as a SEPARATE zip (sing-box-core-windows.zip) so the
# program zip stays small and downloads reliably. Extract it next to the
# program so core/sing-box.exe sits beside app.py / the exe. Resolution
# order: core/ next to the app, then the PyInstaller onefile bundle
# (sys._MEIPASS, when built with core present), then a persistent per-user
# copy shared by future versions, then PATH. Download is only a fallback.
# Once found anywhere, the core is copied to the persistent folder and
# reused forever — it is only needed once.

BUNDLED_CORE_VERSION = "v1.14.11"


def missing_core_message():
    """Plain instructions shown when no sing-box core is found."""
    return ("sing-box core not found. Download the separate core file "
            + CORE_ZIP_NAME + " and extract it next to this program, so "
            "there is a core folder beside app.py / the exe "
            "(core\\sing-box.exe inside it). Or use Settings > "
            "Download Core. You only need to do this once — after that "
            "the core is saved and reused by future versions. Without "
            "the core only a TCP pre-check is possible (no exit "
            "IP/country, no Muse check).")


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def persistent_core_dir(env=None, home=None):
    """Per-user core folder shared across versions (never re-download)."""
    env = os.environ if env is None else env
    base = env.get("LOCALAPPDATA")
    if not base:
        home = home or os.path.expanduser("~")
        base = os.path.join(home, "AppData", "Local") if os.name == "nt" \
            else os.path.join(home, ".local", "share")
    return os.path.join(base, "MuseScanner", "core")


def _core_exe_name():
    return "sing-box.exe" if os.name == "nt" else "sing-box"


def core_candidates():
    """Ordered (kind, path) places to look for sing-box."""
    exe = _core_exe_name()
    candidates = [("bundled", os.path.join(app_dir(), "core", exe))]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(("bundled", os.path.join(meipass, "core", exe)))
    candidates.append(("persistent",
                       os.path.join(persistent_core_dir(), exe)))
    candidates.append(("app", os.path.join(app_dir(), exe)))
    return candidates


def resolve_core(candidates=None, exists=None):
    """First existing core as (path, kind), else (None, None).

    Testable with fake candidate paths. PATH lookup is the last resort and
    only happens for the real candidate list.
    """
    exists = exists or os.path.isfile
    real = candidates is None
    for kind, path in (core_candidates() if real else candidates):
        if path and exists(path):
            return path, kind
    if real:
        found = shutil.which(_core_exe_name()) or shutil.which("sing-box")
        if found:
            return found, "path"
    return None, None


def find_core():
    """Path to a usable sing-box, or None (download is only a fallback)."""
    return resolve_core()[0]


def bundled_core_version():
    """Version string from core/VERSION.txt next to the app, if present."""
    for folder in (os.path.join(app_dir(), "core"),
                   os.path.join(getattr(sys, "_MEIPASS", ""), "core")):
        try:
            with open(os.path.join(folder, "VERSION.txt"),
                      encoding="utf-8") as fh:
                first = fh.readline().strip()
            m = re.search(r"v\d+\.\d+\.\d+", first)
            if m:
                return m.group(0)
        except Exception:
            continue
    return BUNDLED_CORE_VERSION


def ensure_persistent_core(core_path, core_kind=None, log=lambda msg: None):
    """Copy a found core to the persistent per-user folder once, so
    future versions reuse it without any download. Returns the path to
    use (persistent copy when available, otherwise the original)."""
    if not core_path:
        return None
    target_dir = persistent_core_dir()
    target = os.path.join(target_dir, os.path.basename(core_path))
    if os.path.abspath(core_path) == os.path.abspath(target):
        return core_path
    if os.path.isfile(target):
        return target
    try:
        os.makedirs(target_dir, exist_ok=True)
        src_dir = os.path.dirname(core_path)
        for name in (os.path.basename(core_path), "libcronet.dll",
                     "LICENSE-sing-box.txt", "VERSION.txt"):
            src = os.path.join(src_dir, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(target_dir, name))
        if os.path.isfile(target):
            log("sing-box core saved for future versions: %s" % target)
            return target
    except Exception as exc:
        log("Could not copy core to persistent folder (%s); "
            "using the copy next to the program." % exc)
    return core_path


def download_singbox(log=lambda msg: None):
    """Repair fallback only: download the official sing-box Windows
    release from GitHub (SagerNet/sing-box) into the persistent per-user
    core folder, verifying the SHA-256 digest GitHub publishes for the
    asset. Returns path to sing-box.exe. Fallback only — normally the
    separate core zip (extracted next to the program) is used."""
    api = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
    release = json.loads(fetch_text(api, timeout=30))
    asset = None
    for item in release.get("assets", []):
        name = item.get("name", "")
        if name.endswith("windows-amd64.zip"):
            asset = item
            break
    if not asset:
        raise RuntimeError("Windows sing-box asset not found in latest release")
    log("Downloading %s ... (fallback; normally the separate core "
        "zip is extracted next to the program)"
        % asset["name"])
    core_dir = persistent_core_dir()
    os.makedirs(core_dir, exist_ok=True)
    zip_path = os.path.join(core_dir, asset["name"])
    req = urllib.request.Request(asset["browser_download_url"],
                                 headers=USER_AGENT)
    digest = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=120) as resp, \
            open(zip_path, "wb") as fh:
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            digest.update(chunk)
            fh.write(chunk)
    expected = (asset.get("digest") or "").removeprefix("sha256:")
    if expected and digest.hexdigest() != expected:
        os.unlink(zip_path)
        raise RuntimeError("sing-box download SHA-256 mismatch; discarded")
    target = None
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            base = os.path.basename(member).lower()
            if base in ("sing-box.exe", "libcronet.dll"):
                out = os.path.join(core_dir, os.path.basename(member))
                with zf.open(member) as src, open(out, "wb") as dst:
                    dst.write(src.read())
                if base == "sing-box.exe":
                    target = out
            elif base == "license":
                with zf.open(member) as src, open(
                        os.path.join(core_dir, "LICENSE-sing-box.txt"),
                        "wb") as dst:
                    dst.write(src.read())
    if not target:
        raise RuntimeError("sing-box.exe not found inside the release zip")
    try:
        os.unlink(zip_path)
    except OSError:
        pass
    log("sing-box ready: %s" % target)
    return target


# ---------------------------------------------------------------------------
# Scan orchestration (used by the GUI; also usable headless)
# ---------------------------------------------------------------------------


class Scanner:
    """3-stage funnel scan (v9):

    Pre-scan                  Full list first, aggressive dedup BEFORE
                               any network test (see prepare_configs).
    Stage 1 "Works?"          TCP pre-check for all, then ONE lightweight
                               tunnel request (exit IP/country) for TCP
                               survivors only; dedup by exit IP.
    Stage 2 "Muse country?"  Local allowlist filter, zero network.
    Stage 3 "Works for Muse?" Endpoint tests + geo cross-check + risk
                               rating, ONLY for stage-2 survivors.

    Nothing expensive runs for a config that cannot pass it: no
    muse.ai/auth tests and no second geo lookup for dead, duplicate or
    non-Muse-country configs.
    """

    def __init__(self, core_path=None, concurrency=200, tcp_timeout=2.0,
                 tunnel_timeout=6, tunnel_workers=10,
                 excluded_countries=None, allowed_countries=None,
                 exclude_hosting=True, stage3_cap=0,
                 max_per_host_port=0, hunt_clean_target=5,
                 output_dir=None, log=lambda msg: None,
                 on_result=lambda res: None,
                 on_progress=lambda done, total, phase: None,
                 on_funnel=lambda funnel: None, tester=None):
        self.core_path = core_path
        self.concurrency = max(1, concurrency)
        self.tcp_timeout = tcp_timeout
        self.tunnel_timeout = tunnel_timeout
        self.tunnel_workers = max(1, tunnel_workers)
        self.stage3_cap = max(0, int(stage3_cap or 0))  # 0 = no cap
        self.max_per_host_port = max(0, int(max_per_host_port or 0))
        # Hunt: stage 3 runs in batches, likeliest-clean first, and
        # stops once this many clean configs are found (0 = test all).
        self.hunt_clean_target = max(0, int(hunt_clean_target or 0))
        self._last_export = 0.0
        self._since_export = 0
        self.excluded = excluded_countries or set()
        self.allowed = (allowed_countries
                        if allowed_countries is not None
                        else default_allowed_countries())
        self.exclude_hosting = exclude_hosting
        self.output_dir = output_dir or default_output_dir()
        self.log = log
        self.on_result = on_result
        self.on_progress = on_progress
        self.on_funnel = on_funnel
        self.stop_event = threading.Event()
        self.tester = tester if tester is not None else (
            TunnelTester(core_path, timeout=tunnel_timeout)
            if core_path else None)
        self.results = []
        self.funnel = self._new_funnel()

    @staticmethod
    def _new_funnel():
        return {"fetched": 0, "parsed": 0, "after_dedup": 0,
                "duplicates_removed": 0, "per_protocol": {},
                "total": 0, "tcp_alive": 0, "working": 0,
                "deduped": 0, "muse_country": 0,
                "usable": 0, "clean": 0, "risky": 0}

    def stop(self):
        self.stop_event.set()
        if self.tester:
            self.tester.kill_all()

    def _emit_funnel(self):
        try:
            self.on_funnel(dict(self.funnel))
        except Exception:
            pass

    def funnel_summary(self):
        f = self.funnel
        return ("Funnel: %d fetched → %d parsed → %d after dedup "
                "(-%d duplicates) → %d working → %d in Muse "
                "countries → %d usable (%d clean, %d risky)"
                % (f.get("fetched", f["total"]), f.get("parsed", f["total"]),
                   f.get("after_dedup", f["total"]),
                   f.get("duplicates_removed", 0), f["working"],
                   f["muse_country"], f["usable"], f["clean"],
                   f.get("risky", 0)))

    def _export_live(self, force=False):
        # Rewriting all export files after every single result is O(n^2)
        # and was a real bottleneck on big scans; throttle to ~1/sec.
        self._since_export += 1
        now = time.time()
        if not force and self._since_export < 25 and now - self._last_export < 1.0:
            return
        self._since_export = 0
        self._last_export = now
        try:
            export_results(self.results, self.output_dir,
                           funnel=self.funnel)
        except Exception as exc:
            self.log("Export failed: %s" % exc)

    def _run_parallel(self, items, fn, phase, on_done,
                      progress_offset=0, progress_total=None):
        """Run fn(item) in a thread pool; on_done(item, result) per item.
        Returns list of (item, result) completed. Stop-aware."""
        done_pairs = []
        if not items:
            return done_pairs
        pool = ThreadPoolExecutor(max_workers=self.tunnel_workers)
        try:
            futures = {pool.submit(fn, item): item for item in items}
            done = 0
            for future in as_completed(futures):
                if self.stop_event.is_set():
                    break
                item = futures[future]
                try:
                    res = future.result()
                except Exception as exc:  # never crash the whole scan
                    res = Result(config=item.config
                                 if isinstance(item, Result) else item,
                                 reason="test error: %s" % exc)
                done += 1
                done_pairs.append((item, res))
                on_done(item, res)
                self.on_progress(progress_offset + done,
                                 progress_total or len(items), phase)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        return done_pairs

    def run(self, configs, prescan_stats=None):
        """Run the 3-stage funnel. Returns list[Result].
        Safe to call in a thread. Aggressive dedup happens here, before
        ANY network test, even if the caller already deduped."""
        self.results = []
        prescan_stats = prescan_stats or {}
        configs, dedup_stats = dedup_configs_with_stats(
            list(configs), max_per_host_port=self.max_per_host_port)
        total = len(configs)
        self.funnel = self._new_funnel()
        self.funnel.update({
            "fetched": prescan_stats.get("fetched", dedup_stats["input"]),
            "parsed": prescan_stats.get("parsed", dedup_stats["input"]),
            "after_dedup": total,
            "duplicates_removed": (
                prescan_stats.get("removed", 0) + dedup_stats["removed"]),
            "per_protocol": dedup_stats["per_protocol"],
            "total": total})
        self._emit_funnel()
        by_protocol = ", ".join(
            "%s %d" % kv for kv in dedup_stats["per_protocol"].items()) \
            or "none"
        self.log(
            "Pre-scan dedup: %d fetched -> %d parsed -> %d after dedup "
            "(removed %d duplicate(s) before any test). By protocol: %s"
            % (self.funnel["fetched"], self.funnel["parsed"], total,
               self.funnel["duplicates_removed"], by_protocol))

        # ---- Stage 1a: TCP pre-check for everything (fast) ----------
        self.log("Stage 1/3 — Works? TCP pre-check of %d config(s)..."
                 % total)
        tcp_results = {}
        done = 0
        pool = ThreadPoolExecutor(max_workers=self.concurrency)
        try:
            futures = {pool.submit(tcp_check, c.host, c.port,
                                   self.tcp_timeout): c for c in configs}
            for future in as_completed(futures):
                if self.stop_event.is_set():
                    break
                cfg = futures[future]
                ok, latency = future.result()
                tcp_results[id(cfg)] = Result(
                    config=cfg, tcp_ok=ok, tcp_latency_ms=latency,
                    latency_ms=latency if ok else -1, stage=1,
                    reason="" if ok else "TCP connect failed (stage 1)")
                done += 1
                self.on_progress(done, total, "Stage 1/3 · TCP")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        alive = [r for r in tcp_results.values() if r.tcp_ok]
        self.funnel["tcp_alive"] = len(alive)
        self._emit_funnel()
        self.log("Stage 1: %d configs → %d TCP alive"
                 % (total, len(alive)))

        if not self.tester:
            self.log("No sing-box core: showing TCP-only results. "
                     + missing_core_message())
            for res in tcp_results.values():
                if res.tcp_ok:
                    res.reason = ("TCP ok, no core for tunnel test "
                                  "(stage 1)")
            self.results = list(tcp_results.values())
            for res in self.results:
                self.on_result(res)
            self._export_live(force=True)
            self.log(self.funnel_summary())
            return self.results

        final = {id(r.config): r for r in tcp_results.values()
                 if not r.tcp_ok}

        # ---- Stage 1b: ONE lightweight tunnel request per survivor --
        self.log("Stage 1/3 — Works? Tunnel test (exit IP/country only) "
                 "of %d config(s)..." % len(alive))
        legacy = not hasattr(self.tester, "test_stage1")

        def stage1_fn(tcp_res):
            if legacy:  # old-style tester: full test, already stage 3
                return self.tester.test(tcp_res.config, self.excluded,
                                        self.allowed,
                                        self.exclude_hosting)
            return self.tester.test_stage1(tcp_res.config)

        def stage1_done(tcp_res, res):
            res.tcp_ok = True
            res.tcp_latency_ms = tcp_res.tcp_latency_ms
            if not res.stage:
                res.stage = 1
            final[id(res.config)] = res
            self.results = list(final.values())
            self.on_result(res)
            self._export_live()

        self._run_parallel(alive, stage1_fn, "Stage 1/3 · Tunnel",
                           stage1_done)
        working = [r for r in final.values() if r.tunnel_ok]
        self.funnel["working"] = len(working)
        self._emit_funnel()
        self.log("Stage 1: %d configs → %d working" % (total, len(working)))

        # Dedup by exit IP BEFORE any later stage: duplicates never get
        # country/endpoint tests.
        deduped = dedup_by_exit_ip(working)
        keep_ids = {id(r) for r in deduped}
        for res in working:
            if id(res) not in keep_ids:
                res.stage = 1
                res.muse_usable = False
                res.reason = ("duplicate exit IP %s; fastest kept "
                              "(stage 1)" % res.exit_ip)
                self.on_result(res)
        self.funnel["deduped"] = len(deduped)
        self._emit_funnel()
        if len(deduped) != len(working):
            self.log("Stage 1 dedup: %d working → %d unique exit IPs"
                     % (len(working), len(deduped)))
        self.results = list(final.values())
        self._export_live(force=True)  # All_Working + By_Country ready
        if self.stop_event.is_set():
            return self._finish(final)

        # ---- Stage 2: Muse country? (local filter, zero network) ---
        self.log("Stage 2/3 — Muse country? Checking %d working "
                 "config(s) against the launch list..." % len(deduped))
        candidates = []
        # Likeliest-clean first: non-hosting flag from stage 1, then
        # latency. Free lists are almost all datacenter IPs, so this
        # ordering is what makes clean-hunting practical.
        for i, res in enumerate(
                sorted(deduped,
                       key=lambda r: (bool(r.ip_risky),
                                      bool(r.country_mismatch),
                                      r.latency_ms if r.latency_ms >= 0
                                      else 1e9)), 1):
            if res.stage >= 3 and legacy:
                # Legacy tester already ran endpoint tests in stage 1.
                if res.muse_usable or res.muse_ok:
                    candidates.append(res)
                continue
            gate_ok, gate_reason = country_gate(
                res.country, allowed=self.allowed, excluded=self.excluded)
            if gate_ok:
                res.stage = 2
                res.reason = ("working, %s in Muse launch list "
                              "(stage 2)" % (res.country or "?"))
                candidates.append(res)
            else:
                res.stage = 2
                res.muse_ok = False
                res.muse_usable = False
                res.reason = "%s (stage 2)" % gate_reason
                res.muse_risk = muse_risk_rating(res)
                self.on_result(res)
            self.on_progress(i, len(deduped), "Stage 2/3 · Countries")
        self.funnel["muse_country"] = len(candidates)
        self._emit_funnel()
        self.log("Stage 2: %d working → %d in Muse countries"
                 % (len(deduped), len(candidates)))
        self.results = list(final.values())
        self._export_live(force=True)
        if self.stop_event.is_set():
            return self._finish(final)

        # Optional cap: only the likeliest-clean N candidates get stage 3.
        if self.stage3_cap and len(candidates) > self.stage3_cap:
            skipped = candidates[self.stage3_cap:]
            candidates = candidates[:self.stage3_cap]
            for res in skipped:
                res.reason = ("stage 3 cap reached (%d); not Muse-tested "
                              "(stage 3 skipped)" % self.stage3_cap)
                self.on_result(res)
            self.log("Stage 3 cap: testing likeliest-clean %d of %d candidates"
                     % (len(candidates),
                        len(candidates) + len(skipped)))

        # ---- Stage 3: Works for Muse? (survivors only) --------------
        self.log("Stage 3/3 — Works for Muse? Endpoint tests for %d "
                 "candidate(s) only..." % len(candidates))

        def stage3_fn(res):
            if legacy or res.stage >= 3:
                return res
            return self.tester.test_stage3(
                res, self.excluded, self.allowed, self.exclude_hosting)

        def stage3_done(_item, res):
            final[id(res.config)] = res
            self.results = list(final.values())
            self.on_result(res)
            self._export_live()
            if res.muse_usable:
                self.log("USABLE %s %s:%s -> %s (%s) %.0fms %s"
                         % (res.config.protocol, res.config.host,
                            res.config.port, res.exit_ip, res.country,
                            res.latency_ms, res.muse_risk or "clean"))

        # Hunt for clean configs in batches (likeliest-clean first):
        # stop stage 3 as soon as enough clean ones are found instead
        # of endpoint-testing every candidate. 0 = test all candidates.
        tested = 0
        batch_size = max(1, self.tunnel_workers)
        while tested < len(candidates) and not self.stop_event.is_set():
            batch = candidates[tested:tested + batch_size]
            self._run_parallel(batch, stage3_fn, "Stage 3/3 · Muse",
                               stage3_done, progress_offset=tested,
                               progress_total=len(candidates))
            tested += len(batch)
            clean_found = len([r for r in final.values()
                               if is_clean_result(r)])
            if self.hunt_clean_target and \
                    clean_found >= self.hunt_clean_target and \
                    tested < len(candidates):
                skipped = candidates[tested:]
                for res in skipped:
                    res.reason = (
                        "clean hunt target reached (%d clean found); "
                        "not Muse-tested (stage 3 skipped)"
                        % clean_found)
                    self.on_result(res)
                self.log(
                    "Clean hunt: %d clean config(s) found after testing "
                    "%d/%d candidates — stopping stage 3 early."
                    % (clean_found, tested, len(candidates)))
                break
        return self._finish(final)

    def _finish(self, final):
        self.results = list(final.values())
        verified = dedup_by_exit_ip(self.results)
        usable = [r for r in verified if r.muse_usable]
        self.funnel["working"] = len(
            [r for r in self.results if r.tunnel_ok])
        self.funnel["deduped"] = len(verified)
        self.funnel["usable"] = len(usable)
        self.funnel["clean"] = len(
            [r for r in usable if is_clean_result(r)])
        self.funnel["risky"] = len(usable) - self.funnel["clean"]
        self._emit_funnel()
        stats = export_results(self.results, self.output_dir,
                               funnel=self.funnel)
        self.log("Stage 3: %d in Muse countries → %d usable "
                 "(%d clean, %d risky)"
                 % (self.funnel["muse_country"], stats["muse_usable"],
                    self.funnel["clean"], self.funnel["risky"]))
        if self.funnel["clean"]:
            self.log("Try Muse_Usable_Clean.txt first (%d clean "
                     "config(s)); see REPORT.txt in the output folder."
                     % self.funnel["clean"])
        elif usable:
            self.log(
                "WARNING: no clean config found in this scan — all %d "
                "usable config(s) are risky datacenter/hosting IPs and "
                "usually give 'something went wrong' in Muse. Scan "
                "again, add more sources, or keep hunting for clean "
                "IPs (Settings: Hunt until N clean found). "
                "See REPORT.txt." % len(usable))
        else:
            risky_excluded = len([
                r for r in self.results
                if "Exclude hosting/proxy IPs" in (r.reason or "")])
            self.log(
                "WARNING: no clean config found in this scan%s. "
                "Risky datacenter IPs usually give 'something went "
                "wrong' in Muse. Scan again, add more sources, or "
                "keep hunting for clean IPs. See REPORT.txt."
                % ((" (%d risky IP(s) were excluded)" % risky_excluded)
                   if risky_excluded else ""))
        self.log("Done. " + self.funnel_summary()
                 + ". Output: %s (REPORT.txt, Muse_Usable_Clean.txt, "
                   "Muse_Usable.txt, All_Working.txt)" % self.output_dir)
        return self.results



# ---------------------------------------------------------------------------
# GUI (Tkinter) — decluttered tabs, dark theme, funnel counts visible
# ---------------------------------------------------------------------------

# Palette (dark theme, accent colours for the main actions)
_BG = "#0B1220"
_PANEL = "#16213A"
_PANEL_DARK = "#0F172A"
_TEXT = "#E2E8F0"
_MUTED = "#94A3B8"
_PURPLE = "#7C3AED"
_BLUE = "#2563EB"
_TEAL = "#0D9488"
_GREEN = "#16A34A"
_RED = "#DC2626"
_ORANGE = "#EA580C"
_GREY_BTN = "#24314F"


def build_gui(root):
    """Build the whole window inside `root`. Returns a dict of key widgets
    (used by the headless visibility check). Does not start mainloop."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root.title(APP_NAME)
    root.geometry("1180x800")
    root.minsize(980, 640)
    root.configure(bg=_BG)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=_BG, foreground=_TEXT,
                    font=("Segoe UI", 10))
    style.configure("TFrame", background=_BG)
    style.configure("Card.TFrame", background=_PANEL)
    style.configure("TLabel", background=_BG, foreground=_TEXT)
    style.configure("Card.TLabel", background=_PANEL, foreground=_TEXT)
    style.configure("Section.TLabel", background=_PANEL, foreground=_TEXT,
                    font=("Segoe UI", 11, "bold"))
    style.configure("Title.TLabel", background=_BG, foreground="white",
                    font=("Segoe UI", 20, "bold"))
    style.configure("Sub.TLabel", background=_BG, foreground=_MUTED,
                    font=("Segoe UI", 10))
    style.configure("Status.TLabel", background=_PANEL, foreground=_TEXT,
                    font=("Segoe UI", 10, "bold"))
    style.configure("TEntry", fieldbackground=_PANEL_DARK,
                    foreground=_TEXT, insertcolor=_TEXT, padding=4)
    style.configure("Treeview", background=_PANEL_DARK,
                    fieldbackground=_PANEL_DARK, foreground=_TEXT,
                    rowheight=26, font=("Segoe UI", 10), borderwidth=0)
    style.configure("Treeview.Heading", background=_GREY_BTN,
                    foreground="white", font=("Segoe UI", 10, "bold"),
                    padding=6)
    style.map("Treeview", background=[("selected", _BLUE)])
    style.configure("TProgressbar", troughcolor=_PANEL_DARK,
                    background=_TEAL, thickness=14)
    style.configure("TNotebook", background=_BG, borderwidth=0)
    style.configure("TNotebook.Tab", background=_GREY_BTN,
                    foreground=_TEXT, font=("Segoe UI", 11, "bold"),
                    padding=(18, 8))
    style.map("TNotebook.Tab",
              background=[("selected", _PANEL)],
              foreground=[("selected", "white")])

    def big_button(parent, text, command, bg, font_size=11):
        btn = tk.Button(
            parent, text=text, command=command, bg=bg, fg="white",
            activebackground=bg, activeforeground="white",
            font=("Segoe UI", font_size, "bold"), relief="flat", bd=0,
            padx=16, pady=10, cursor="hand2",
            disabledforeground="#CBD5E1")
        return btn

    def small_button(parent, text, command):
        return tk.Button(
            parent, text=text, command=command, bg=_GREY_BTN, fg=_TEXT,
            activebackground=_BLUE, activeforeground="white",
            font=("Segoe UI", 9, "bold"), relief="flat", bd=0,
            padx=10, pady=6, cursor="hand2")

    ui_queue = queue.Queue()
    _core_path, _core_kind = resolve_core()
    state = {"scanner": None,
             "core_path": ensure_persistent_core(_core_path, _core_kind),
             "core_kind": _core_kind,
             "subscriptions": load_subscriptions(),
             "counts": {"total": 0, "working": 0, "muse": 0, "clean": 0},
             "seen_working": set(), "seen_muse": set(), "seen_clean": set(),
             "row_ids": {}}

    root.columnconfigure(0, weight=1)
    root.rowconfigure(1, weight=1)

    # --- header -----------------------------------------------------------
    header = ttk.Frame(root, padding=(16, 10, 16, 2))
    header.grid(row=0, column=0, sticky="ew")
    header.columnconfigure(0, weight=1)
    title_box = ttk.Frame(header)
    title_box.grid(row=0, column=0, sticky="w")
    ttk.Label(title_box, text="⚡ " + APP_NAME,
              style="Title.TLabel").pack(anchor="w")
    ttk.Label(title_box,
              text="Check V2Ray configs and keep the ones usable for Muse",
              style="Sub.TLabel").pack(anchor="w")
    core_pill = tk.Label(header, text="", font=("Segoe UI", 10, "bold"),
                         padx=14, pady=7)
    core_pill.grid(row=0, column=1, sticky="e")

    def refresh_core_label():
        if state["core_path"]:
            core_pill.config(
                text="● Core: ready ✓ (sing-box %s)"
                     % bundled_core_version(),
                bg=_GREEN, fg="white")
        elif os.path.isfile(os.path.join(app_dir(), "core",
                                         "sing-box.exe")):
            # Separate Windows core present (previewing on non-Windows).
            core_pill.config(
                text="● Core: ready ✓ (sing-box %s)"
                     % bundled_core_version(),
                bg=_GREEN, fg="white")
        else:
            core_pill.config(
                text="● Core: missing — add " + CORE_ZIP_NAME
                     + " next to the program (TCP-only)",
                bg=_RED, fg="white")

    refresh_core_label()

    # --- decluttered tabs: Scan (main) / Subscriptions / Settings ------
    notebook = ttk.Notebook(root)
    notebook.grid(row=1, column=0, sticky="nsew", padx=12, pady=(6, 8))
    scan_tab = ttk.Frame(notebook, padding=12)
    subs_tab = ttk.Frame(notebook, padding=12)
    settings_tab = ttk.Frame(notebook, padding=12)
    notebook.add(scan_tab, text="  ▶  Scan  ")
    notebook.add(subs_tab, text="  📋  Subscriptions  ")
    notebook.add(settings_tab, text="  ⚙  Settings  ")
    scan_tab.columnconfigure(0, weight=1)
    scan_tab.rowconfigure(3, weight=1)
    subs_tab.columnconfigure(0, weight=1)
    settings_tab.columnconfigure(0, weight=1)

    # Main tab: ONLY the essentials — one primary row.
    toolbar = tk.Frame(scan_tab, bg=_PANEL, padx=10, pady=10)
    toolbar.grid(row=0, column=0, sticky="ew")
    free_btn = big_button(toolbar, "⚡ Add Free Config Sources",
                          lambda: add_free_sources(), _ORANGE, 12)
    free_btn.pack(side="left", padx=(0, 10))
    warp_btn = big_button(toolbar, "☁ Add WARP (free)",
                          lambda: add_warp(), _TEAL, 12)
    warp_btn.pack(side="left", padx=(0, 10))
    scan_btn = big_button(toolbar, "▶ Scan", lambda: start_scan(),
                          _GREEN, 13)
    scan_btn.pack(side="left", padx=(0, 10))
    stop_btn = big_button(toolbar, "■ Stop & Save",
                          lambda: stop_scan(), _RED, 12)
    stop_btn.config(state="disabled")
    stop_btn.pack(side="left")
    saved_count_var = tk.StringVar(value="")
    tk.Label(scan_tab, textvariable=saved_count_var, bg=_BG, fg=_MUTED,
             font=("Segoe UI", 10, "bold")) \
        .grid(row=1, column=0, sticky="w", pady=(8, 0))
    funnel_var = tk.StringVar(
        value="Funnel:  Dedup first  →  Stage 1 Works?  →  "
              "Stage 2 Muse country?  →  Stage 3 Works for Muse?")
    tk.Label(scan_tab, textvariable=funnel_var, bg=_PANEL, fg="#7DD3FC",
             font=("Segoe UI", 11, "bold"), padx=12, pady=7) \
        .grid(row=2, column=0, sticky="ew", pady=(6, 0))

    # Subscriptions tab: manager + add/discover + scan-saved.
    subs_toolbar = tk.Frame(subs_tab, bg=_PANEL, padx=10, pady=8)
    subs_toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
    add_btn = big_button(subs_toolbar, "➕ Add Subscription Links...",
                         lambda: open_add_subs_dialog(), _PURPLE)
    add_btn.pack(side="left", padx=(0, 8))
    discover_btn = big_button(subs_toolbar, "🔎 Discover Subs from Links",
                              lambda: discover_subs_from_links_box(), _BLUE)
    discover_btn.pack(side="left", padx=(0, 8))
    scan_saved_btn = big_button(subs_toolbar, "▶ Scan All Saved Subs",
                                lambda: start_scan(saved_only=True), _TEAL)
    scan_saved_btn.pack(side="left", padx=(0, 8))
    small_button(subs_toolbar, "Load .txt", lambda: load_file()) \
        .pack(side="left", padx=(0, 10))
    scan_after_var = tk.BooleanVar(value=False)
    tk.Checkbutton(
        subs_toolbar, text="Scan after adding free sources",
        variable=scan_after_var, bg=_PANEL, fg=_TEXT,
        selectcolor=_PANEL_DARK, activebackground=_PANEL,
        activeforeground=_TEXT, font=("Segoe UI", 9, "bold")) \
        .pack(side="left")

    left = ttk.Frame(subs_tab, style="Card.TFrame", padding=12)
    left.grid(row=1, column=0, sticky="nsew")
    left.columnconfigure(0, weight=1)
    subs_tab.rowconfigure(1, weight=1)

    ttk.Label(left, text="Subscription URLs / config links (one per line)",
              style="Section.TLabel").grid(row=0, column=0, sticky="w")
    links_text = tk.Text(left, height=4, wrap="none", bg=_PANEL_DARK,
                         fg=_TEXT, insertbackground=_TEXT, relief="flat",
                         font=("Consolas", 10), padx=8, pady=6)
    links_text.grid(row=1, column=0, sticky="ew", pady=(4, 10))

    ttk.Label(left, text="Saved subscriptions  (☑ = included in Scan)",
              style="Section.TLabel").grid(row=2, column=0, sticky="w")
    subs_table = ttk.Treeview(
        left, columns=("enabled", "kind", "url"), show="headings",
        height=9, selectmode="extended")
    for col, title, width in [("enabled", "On", 42), ("kind", "Type", 105),
                              ("url", "Subscription / config link", 230)]:
        subs_table.heading(col, text=title)
        subs_table.column(col, width=width, anchor="w",
                          stretch=(col == "url"))
    subs_table.tag_configure("odd", background="#131F38")
    subs_table.tag_configure("even", background=_PANEL_DARK)
    subs_table.grid(row=3, column=0, sticky="ew", pady=(4, 6))
    subs_row = tk.Frame(left, bg=_PANEL)
    subs_row.grid(row=4, column=0, sticky="ew", pady=(0, 10))
    small_button(subs_row, "Toggle On/Off",
                 lambda: toggle_selected_subs()).pack(side="left", padx=(0, 6))
    small_button(subs_row, "Remove Selected",
                 lambda: remove_selected_subs()).pack(side="left")

    ttk.Label(settings_tab, text="Speed settings (fast defaults)",
              style="Section.TLabel").grid(row=0, column=0, sticky="w")
    settings = tk.Frame(settings_tab, bg=_PANEL)
    settings.grid(row=1, column=0, sticky="ew", pady=(4, 0))
    for col in (1, 3):
        settings.columnconfigure(col, weight=1)

    def setting(row, col, label, value, width=7):
        ttk.Label(settings, text=label, style="Card.TLabel") \
            .grid(row=row, column=col, sticky="w", padx=(0, 4), pady=3)
        var = tk.StringVar(value=value)
        ttk.Entry(settings, textvariable=var, width=width) \
            .grid(row=row, column=col + 1, sticky="ew", padx=(0, 10), pady=3)
        return var

    concurrency_var = setting(0, 0, "TCP concurrency", "200")
    timeout_var = setting(0, 2, "TCP timeout (s)", "2")
    tunnel_workers_var = setting(1, 0, "Tunnel workers", "10")
    tunnel_timeout_var = setting(1, 2, "Tunnel timeout (s)", "6")
    excluded_var = setting(2, 0, "Excluded countries",
                           DEFAULT_EXCLUDED_COUNTRIES, width=12)
    stage3_cap_var = setting(2, 2, "Stage 3 cap (0 = all)", "0")
    max_per_host_var = setting(0, 0, "Max per host:port (0 = all)", "0")
    hunt_clean_var = setting(3, 2, "Hunt until N clean (0 = all)", "5")
    ttk.Label(settings, text="Muse launch countries (allowlist; "
              "IN = iPhone/WhatsApp only)", style="Card.TLabel") \
        .grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))
    allowed_var = tk.StringVar(value=DEFAULT_ALLOWED_COUNTRIES)
    ttk.Entry(settings, textvariable=allowed_var) \
        .grid(row=5, column=0, columnspan=4, sticky="ew", pady=3)
    exclude_hosting_var = tk.BooleanVar(value=True)
    tk.Checkbutton(
        settings, text="Exclude hosting/proxy IPs (cleanest only) — ON by default",
        variable=exclude_hosting_var, bg=_PANEL, fg=_TEXT,
        selectcolor=_PANEL_DARK, activebackground=_PANEL,
        activeforeground=_TEXT, font=("Segoe UI", 10)) \
        .grid(row=6, column=0, columnspan=4, sticky="w", pady=3)
    ttk.Label(settings, text="Output folder", style="Card.TLabel") \
        .grid(row=7, column=0, sticky="w", padx=(0, 4), pady=3)
    output_var = tk.StringVar(value=default_output_dir())
    ttk.Entry(settings, textvariable=output_var) \
        .grid(row=7, column=1, columnspan=2, sticky="ew",
              padx=(0, 6), pady=3)
    small_button(settings, "Browse", lambda: choose_output()) \
        .grid(row=7, column=3, sticky="ew", pady=3)
    ttk.Label(settings_tab, text="sing-box core (separate download — "
              "only needed once)", style="Section.TLabel") \
        .grid(row=2, column=0, sticky="w", pady=(16, 4))
    core_row = tk.Frame(settings_tab, bg=_BG)
    core_row.grid(row=3, column=0, sticky="ew")
    small_button(core_row, "⬇ Download Core",
                 lambda: download_core()).pack(side="left", padx=(0, 6))
    small_button(core_row, "Pick Core...",
                 lambda: pick_core()).pack(side="left", padx=(0, 6))
    small_button(core_row, "Open Output Folder",
                 lambda: open_output()).pack(side="left", padx=(0, 6))
    small_button(core_row, "☁ Regenerate WARP account",
                 lambda: add_warp(force_new=True)).pack(side="left")
    tk.Label(settings_tab, bg=_BG, fg=_MUTED, wraplength=900,
             justify="left", font=("Segoe UI", 10),
             text="sing-box is a separate download so this program "
                  "stays small: download " + CORE_ZIP_NAME + " and "
                  "extract it next to the program so there is a core "
                  "folder beside app.py / the exe (core/sing-box.exe, "
                  "sing-box %s). It is then copied once to a per-user "
                  "folder and reused by future versions — you only "
                  "need it once. Or use the Download Core button here."
                  % bundled_core_version()) \
        .grid(row=4, column=0, sticky="w", pady=(8, 0))

    right = ttk.Frame(scan_tab, style="Card.TFrame", padding=12)
    right.grid(row=3, column=0, sticky="nsew", pady=(8, 0))
    right.columnconfigure(0, weight=1)
    right.rowconfigure(1, weight=2)
    right.rowconfigure(4, weight=1)
    ttk.Label(right, text="Results", style="Section.TLabel") \
        .grid(row=0, column=0, sticky="w")
    columns = ("protocol", "host", "country", "exit_ip", "latency",
               "muse", "muse_status", "auth_status", "ip_type",
               "muse_risk", "reason")
    table = ttk.Treeview(right, columns=columns, show="headings", height=10)
    for col, title, width in [
            ("protocol", "Protocol", 88), ("host", "Host:Port", 150),
            ("country", "CC", 42), ("exit_ip", "Exit IP", 125),
            ("latency", "ms", 52), ("muse", "Muse", 72),
            ("muse_status", "muse.ai", 76), ("auth_status", "auth", 52),
            ("ip_type", "IP type", 86), ("muse_risk", "Risk", 120),
            ("reason", "Reason", 180)]:
        table.heading(col, text=title)
        table.column(col, width=width, minwidth=28, anchor="w",
                     stretch=(col == "reason"))
    table.tag_configure("odd", background="#131F38")
    table.tag_configure("even", background=_PANEL_DARK)
    table.tag_configure("usable", foreground="#4ADE80")
    table.grid(row=1, column=0, sticky="nsew", pady=(4, 8))
    progress = ttk.Progressbar(right, mode="determinate")
    progress.grid(row=2, column=0, sticky="ew", pady=(0, 8))
    log_header = tk.Frame(right, bg=_PANEL)
    log_header.grid(row=3, column=0, sticky="ew")
    ttk.Label(log_header, text="Log", style="Section.TLabel") \
        .pack(side="left")
    log_toggle_btn = small_button(log_header, "Hide log",
                                  lambda: toggle_log())
    log_toggle_btn.pack(side="left", padx=(10, 0))
    log_text = tk.Text(right, height=5, wrap="word", state="disabled",
                       bg=_PANEL_DARK, fg="#A5F3FC", relief="flat",
                       font=("Consolas", 9), padx=8, pady=6)
    log_text.grid(row=4, column=0, sticky="nsew", pady=(4, 0))

    # --- status bar --------------------------------------------------------
    status_bar = tk.Frame(root, bg=_PANEL, padx=14, pady=7)
    status_bar.grid(row=2, column=0, sticky="ew")
    status_var = tk.StringVar(value="Ready")
    tk.Label(status_bar, textvariable=status_var, bg=_PANEL, fg=_TEXT,
             font=("Segoe UI", 10, "bold")).pack(side="left")
    counts_var = tk.StringVar(value="Total: 0   Working: 0   Muse-usable: 0   CLEAN: 0")
    tk.Label(status_bar, textvariable=counts_var, bg=_PANEL, fg=_MUTED,
             font=("Segoe UI", 10, "bold")).pack(side="right")

    def toggle_log():
        if log_text.winfo_ismapped():
            log_text.grid_remove()
            log_toggle_btn.config(text="Show log")
        else:
            log_text.grid()
            log_toggle_btn.config(text="Hide log")

    def refresh_saved_count():
        subs = state["subscriptions"]
        enabled = len(enabled_subscription_links(subs))
        saved_count_var.set(
            "Saved subscriptions: %d enabled / %d total  —  press "
            "⚡ Add Free Config Sources, then ▶ Scan"
            % (enabled, len(subs)))

    def refresh_counts():
        c = state["counts"]
        counts_var.set("Total: %d   Working: %d   Muse-usable: %d   "
                       "CLEAN: %d   risky: %d"
                       % (c["total"], c["working"], c["muse"],
                          c.get("clean", 0),
                          max(0, c["muse"] - c.get("clean", 0))))

    # --- thread-safe UI updates ------------------------------------------
    def log(msg):
        ui_queue.put(("log", str(msg)))

    def poll_queue():
        log_lines = []
        try:
            for _ in range(400):  # batch: never let a flood freeze the GUI
                kind, payload = ui_queue.get_nowait()
                if kind == "log":
                    log_lines.append(payload)
                elif kind == "progress":
                    done, total, phase = payload
                    progress["maximum"] = max(total, 1)
                    progress["value"] = done
                    state["counts"]["total"] = max(
                        state["counts"]["total"], total)
                    status_var.set("%s  %d / %d" % (phase, done, total))
                    root.title("%s — %s %d/%d"
                               % (APP_NAME, phase, done, total))
                    refresh_counts()
                elif kind == "funnel":
                    f = payload
                    funnel_var.set(
                        "Funnel:  %d fetched → %d parsed → %d after dedup "
                        "(-%d duplicates)  →  Stage 1: %d working  →  "
                        "Stage 2: %d Muse countries  →  "
                        "Stage 3: %d usable (%d CLEAN, %d risky)"
                        % (f.get("fetched", 0), f.get("parsed", 0),
                           f.get("after_dedup", f.get("total", 0)),
                           f.get("duplicates_removed", 0),
                           f.get("working", 0), f.get("muse_country", 0),
                           f.get("usable", 0), f.get("clean", 0),
                           f.get("risky", 0)))
                elif kind == "funnel_warp":
                    res = payload
                    funnel_var.set(
                        funnel_var.get()
                        + "   + WARP: 1 tested, exit %s (%s), usable %s"
                        % (res.exit_ip or "-", res.country or "-",
                           "yes" if res.muse_usable else "no"))
                elif kind == "result":
                    res = payload
                    key = id(res.config)
                    if res.tunnel_ok and key not in state["seen_working"]:
                        state["seen_working"].add(key)
                        state["counts"]["working"] += 1
                    if res.muse_usable and key not in state["seen_muse"]:
                        state["seen_muse"].add(key)
                        state["counts"]["muse"] += 1
                    if is_clean_result(res) and \
                            key not in state["seen_clean"]:
                        state["seen_clean"].add(key)
                        state["counts"]["clean"] += 1
                    tags = ["usable"] if res.muse_usable else [
                        "odd" if len(table.get_children()) % 2 else "even"]
                    values = (
                        res.config.protocol,
                        "%s:%s" % (res.config.host, res.config.port),
                        res.country or "-",
                        res.exit_ip or "-",
                        ("%.0f" % res.latency_ms)
                        if res.latency_ms >= 0 else "-",
                        "USABLE" if res.muse_usable
                        else ("ok" if res.muse_ok else "no"),
                        res.muse_status or "-",
                        res.auth_status or "-",
                        res.ip_type or "-",
                        res.muse_risk or muse_risk_rating(res),
                        res.reason)
                    iid = state["row_ids"].get(key)
                    if iid and table.exists(iid):
                        table.item(iid, values=values, tags=tags)
                    else:
                        state["row_ids"][key] = table.insert(
                            "", "end", tags=tags, values=values)
                    refresh_counts()
                elif kind == "warp_done":
                    warp_btn.config(state="normal")
                    status_var.set(payload or "WARP done")
                elif kind == "scan_done":
                    scan_btn.config(state="normal")
                    scan_saved_btn.config(state="normal")
                    stop_btn.config(state="disabled")
                    status_var.set("Done — results saved to output folder")
                    root.title(APP_NAME)
                elif kind == "core_ready":
                    state["core_path"] = payload
                    state["core_kind"] = "persistent"
                    refresh_core_label()
                elif kind == "subs_updated":
                    merged, stats = payload
                    state["subscriptions"] = merged
                    refresh_subs_table()
                    try:
                        saved_to = save_subscriptions(merged)
                        log("Saved subscriptions -> %s" % saved_to)
                    except Exception as exc:
                        log("Could not save subscriptions: %s" % exc)
                    if stats.get("total_presets"):
                        messagebox.showinfo(
                            APP_NAME,
                            "Free config sources added.\n\n"
                            "Added: %d\n"
                            "Skipped (already saved): %d\n\n"
                            "Preset pack: %d subscription links + "
                            "%d extra verified sources + %d direct "
                            "configs.\n\n"
                            "Now press '▶ Scan All Saved Subs' to test "
                            "them.\n\nNote: %s"
                            % (stats["added"], stats["skipped"],
                               stats["preset_subs"],
                               stats["extra_sources"],
                               stats["preset_configs"],
                               FREE_SOURCES_SAFETY_NOTE))
                        if scan_after_var.get():
                            start_scan(saved_only=True)
                    else:
                        messagebox.showinfo(
                            APP_NAME,
                            "Subscriptions updated.\n\n"
                            "Added: %d\nSkipped (duplicate/invalid): %d\n"
                            "Pages that could not be opened: %d\n\n"
                            "Enabled saved subscriptions are included in "
                            "every Scan." % (stats["added"],
                                              stats["skipped"],
                                              stats["errors"]))
        except queue.Empty:
            pass
        if log_lines:
            log_text.config(state="normal")
            log_text.insert("end", "\n".join(log_lines) + "\n")
            # Keep the log bounded so huge scans stay fast.
            if int(log_text.index("end-1c").split(".")[0]) > 600:
                log_text.delete("1.0", "300.0")
            log_text.see("end")
            log_text.config(state="disabled")
        root.after(80, poll_queue)

    # --- actions ----------------------------------------------------------
    def choose_output():
        folder = filedialog.askdirectory(initialdir=output_var.get())
        if folder:
            output_var.set(folder)

    def load_file():
        path = filedialog.askopenfilename(
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        links = decode_subscription(content)
        if links:
            links_text.insert("end", "\n".join(links) + "\n")
            log("Loaded %d config(s) from %s" % (len(links), path))
        else:
            links_text.insert("end", content + "\n")
            log("Loaded raw content from %s" % path)

    # --- saved subscriptions ---------------------------------------------
    def refresh_subs_table():
        refresh_saved_count()
        for item in subs_table.get_children():
            subs_table.delete(item)
        for i, entry in enumerate(state["subscriptions"]):
            subs_table.insert(
                "", "end", iid=entry["url"],
                tags=("odd" if i % 2 else "even",),
                values=("☑" if entry.get("enabled", True) else "☐",
                        entry.get("kind") or classify_link(entry["url"]),
                        entry["url"]))

    def persist_subs():
        refresh_subs_table()
        try:
            save_subscriptions(state["subscriptions"])
        except Exception as exc:
            log("Could not save subscriptions: %s" % exc)

    def toggle_selected_subs(_event=None):
        urls = list(subs_table.selection())
        if not urls:
            return
        by_url = {e["url"]: e for e in state["subscriptions"]}
        for url in urls:
            current = by_url.get(url, {}).get("enabled", True)
            state["subscriptions"] = set_subscription_enabled(
                state["subscriptions"], url, not current)
        persist_subs()
        log("Toggled %d saved subscription(s)." % len(urls))

    def remove_selected_subs():
        urls = list(subs_table.selection())
        if not urls:
            messagebox.showinfo(APP_NAME,
                                "Select saved subscription(s) first.")
            return
        state["subscriptions"] = remove_subscriptions(
            state["subscriptions"], urls)
        persist_subs()
        log("Removed %d saved subscription(s)." % len(urls))

    def add_subscriptions_from_text(text):
        input_links = parse_input_links(text)
        if not input_links:
            messagebox.showwarning(
                APP_NAME, "Paste at least one link first (subscription, "
                "GitHub repo, raw .txt, config link, or a web page link).")
            return
        existing = list(state["subscriptions"])
        log("Adding subscriptions from %d link(s)..." % len(input_links))
        status_var.set("Discovering subscriptions...")

        def worker():
            merged, stats = discover_and_add(input_links, existing, log=log)
            ui_queue.put(("subs_updated", (merged, stats)))

        threading.Thread(target=worker, daemon=True).start()

    def open_add_subs_dialog():
        dialog = tk.Toplevel(root)
        dialog.title("Add Subscription Links — " + APP_NAME)
        dialog.geometry("660x440")
        dialog.configure(bg=_BG)
        dialog.transient(root)
        tk.Label(
            dialog, bg=_BG, fg=_TEXT, wraplength=620, justify="left",
            font=("Segoe UI", 10),
            text="Paste links, one per line. They can be subscription "
                 "URLs, GitHub repo links, raw .txt links, direct config "
                 "links (vless:// ...), or ordinary web page links — "
                 "for web pages the app opens the page itself and "
                 "discovers subscription/config links inside it. "
                 "Everything found is saved and included in Scan."
        ).pack(anchor="w", padx=12, pady=(12, 4))
        text_box = tk.Text(dialog, height=12, wrap="none", bg=_PANEL_DARK,
                           fg=_TEXT, insertbackground=_TEXT, relief="flat",
                           font=("Consolas", 10), padx=8, pady=6)
        text_box.pack(fill="both", expand=True, padx=12, pady=4)
        text_box.focus_set()
        row = tk.Frame(dialog, bg=_BG)
        row.pack(fill="x", padx=12, pady=(4, 12))

        def submit():
            content = text_box.get("1.0", "end")
            dialog.destroy()
            add_subscriptions_from_text(content)

        big_button(row, "➕ Add & Discover Subscriptions",
                   submit, _PURPLE).pack(side="left", padx=(0, 8))
        small_button(row, "Cancel", dialog.destroy).pack(side="left")

    def discover_subs_from_links_box():
        add_subscriptions_from_text(links_text.get("1.0", "end"))

    def add_free_sources():
        """⚡ One click: add Van's preset subs/configs + verified extra
        free sources to Saved subscriptions (deduped, persisted)."""
        existing = list(state["subscriptions"])
        log("Adding preset free config sources (one click)...")
        status_var.set("Adding free config sources...")
        merged, stats = add_preset_sources(existing, log=log)
        ui_queue.put(("subs_updated", (merged, stats)))

    def add_warp(force_new=False):
        """☁ One click: register (once, cached) a free Cloudflare WARP
        account, export warp.conf + WARP_v2rayN.json for v2rayN, and
        test it through the same sing-box pipeline as other configs."""
        warp_btn.config(state="disabled")
        status_var.set("WARP: registering / testing...")
        output_dir = output_var.get()
        allowed = parse_countries(allowed_var.get())
        excluded = parse_excluded_countries(excluded_var.get())
        try:
            tunnel_timeout = float(tunnel_timeout_var.get())
        except ValueError:
            tunnel_timeout = 6.0

        def worker():
            try:
                scanner = state.get("scanner")
                account, reused = get_or_register_warp(
                    output_dir, force_new=force_new, log=log,
                    core_path=state["core_path"],
                    results=(scanner.results if scanner else None),
                    allowed_countries=allowed,
                    tunnel_timeout=tunnel_timeout)
                conf_path, json_path = export_warp_files(
                    account, output_dir)
                log("WARP files saved in %s:" % output_dir)
                log("  %s  <- import THIS into v2rayN (Servers menu -> "
                    "Add custom config / import from file; if your "
                    "v2rayN has 'Add WireGuard server', copy the fields "
                    "from warp.conf instead)" % json_path)
                log("  %s  <- standard WireGuard conf (WireGuard app / "
                    "manual fields for v2rayN)" % conf_path)
                log("  %s  <- cached WARP account, keep private"
                    % warp_cache_path(output_dir))
                if not state["core_path"]:
                    log("WARP: no sing-box core, so no tunnel test. "
                        "Files are ready to import; add the core to "
                        "test exit country/risk here.")
                    ui_queue.put(("warp_done",
                                  "WARP exported (not tested: no core)"))
                    return
                tester = TunnelTester(state["core_path"],
                                      timeout=tunnel_timeout)
                result = test_warp(tester, account,
                                   allowed_countries=allowed,
                                   excluded_countries=excluded, log=log)
                if result is not None:
                    # remember the test in the cache so REPORT.txt keeps
                    # a WARP section after later scans
                    account["last_test"] = {
                        "exit_ip": result.exit_ip,
                        "country": result.country,
                        "latency_ms": result.latency_ms,
                        "muse_status": result.muse_status,
                        "auth_status": result.auth_status,
                        "muse_usable": result.muse_usable,
                        "muse_risk": result.muse_risk,
                        "reason": result.reason,
                        "endpoint_host": result.config.host,
                        "endpoint_port": result.config.port,
                    }
                    try:
                        save_warp_cache(warp_cache_path(output_dir),
                                        account)
                    except Exception:
                        pass
                    # append/replace WARP section in REPORT.txt now
                    try:
                        report_path = os.path.join(output_dir,
                                                   "REPORT.txt")
                        existing = ""
                        if os.path.isfile(report_path):
                            with open(report_path, encoding="utf-8",
                                      errors="replace") as fh:
                                existing = fh.read()
                        marker = "\nCloudflare WARP (free)"
                        if marker in existing:
                            existing = existing[:existing.index(marker)]
                        _atomic_write(
                            report_path,
                            (existing.rstrip() + "\n" if existing else
                             APP_NAME + " — WARP report\n")
                            + warp_report_section(account, result))
                    except Exception as exc:
                        log("WARP: could not update REPORT.txt: %s" % exc)
                    ui_queue.put(("result", result))
                    ui_queue.put(("funnel_warp", result))
                    log("WARP result: exit %s (%s), risk %s, usable %s. %s"
                        % (result.exit_ip or "-", result.country or "-",
                           result.muse_risk or "-", result.muse_usable,
                           result.reason))
                ui_queue.put(("warp_done", "WARP done — files in output "
                              "folder"))
            except WarpError as exc:
                log("WARP: %s" % exc)
                ui_queue.put(("warp_done", "WARP failed — see log"))
            except Exception as exc:
                log("WARP error: %s" % exc)
                ui_queue.put(("warp_done", "WARP failed — see log"))

        threading.Thread(target=worker, daemon=True).start()

    subs_table.bind("<Double-1>", toggle_selected_subs)
    refresh_subs_table()

    def download_core():
        status_var.set("Downloading sing-box core...")

        def worker():
            try:
                path = download_singbox(log=log)
                ui_queue.put(("core_ready", path))
                log("Core downloaded from official SagerNet/sing-box "
                    "GitHub releases.")
            except Exception as exc:
                log("Core download failed: %s" % exc)
        threading.Thread(target=worker, daemon=True).start()

    def pick_core():
        path = filedialog.askopenfilename(
            title="Select sing-box.exe",
            filetypes=[("Executable", "*.exe"), ("All files", "*.*")])
        if not path:
            return
        if "xray" in os.path.basename(path).lower():
            messagebox.showinfo(
                APP_NAME,
                "xray-core does not support Hysteria2, so this app tests "
                "with sing-box. Please pick sing-box.exe instead "
                "(or use the Download Core button).")
            return
        state["core_path"] = path
        state["core_kind"] = "picked"
        refresh_core_label()
        log("Core set to %s" % path)

    def open_output():
        folder = output_var.get()
        os.makedirs(folder, exist_ok=True)
        if os.name == "nt":
            os.startfile(folder)  # noqa: S606 - user-chosen folder
        elif sys.platform == "darwin":
            subprocess.Popen(["open", folder])
        else:
            subprocess.Popen(["xdg-open", folder])

    def start_scan(saved_only=False):
        saved = enabled_subscription_links(state["subscriptions"])
        pasted = [] if saved_only else \
            links_text.get("1.0", "end").splitlines()
        lines, seen = [], set()
        for line in saved + pasted:
            line = line.strip()
            if line and line not in seen:
                seen.add(line)
                lines.append(line)
        if not lines:
            messagebox.showwarning(
                APP_NAME,
                "Press '⚡ Add Free Config Sources' first, or add "
                "subscriptions in the Subscriptions tab.")
            return
        if saved:
            log("Including %d enabled saved subscription(s)." % len(saved))
        try:
            concurrency = int(concurrency_var.get())
            tcp_timeout = float(timeout_var.get())
            tunnel_workers = int(tunnel_workers_var.get())
            tunnel_timeout = float(tunnel_timeout_var.get())
            stage3_cap = int(stage3_cap_var.get())
            max_per_host = int(max_per_host_var.get())
            hunt_clean = int(hunt_clean_var.get())
        except ValueError:
            messagebox.showwarning(APP_NAME,
                                   "Speed settings must be numbers.")
            return
        if not state["core_path"]:
            if not messagebox.askyesno(
                    APP_NAME,
                    missing_core_message()
                    + "\n\nContinue in TCP-only mode?"):
                return
        for item in table.get_children():
            table.delete(item)
        state["counts"] = {"total": 0, "working": 0, "muse": 0, "clean": 0}
        state["seen_working"] = set()
        state["seen_muse"] = set()
        state["seen_clean"] = set()
        state["row_ids"] = {}
        funnel_var.set("Funnel:  Dedup first  →  Stage 1 Works?  →  "
                       "Stage 2 Muse country?  →  Stage 3 Works for Muse?")
        refresh_counts()
        progress["value"] = 0
        scan_btn.config(state="disabled")
        scan_saved_btn.config(state="disabled")
        stop_btn.config(state="normal")
        status_var.set("Fetching subscriptions...")

        excluded = parse_excluded_countries(excluded_var.get())
        allowed = parse_countries(allowed_var.get())
        scanner = Scanner(
            core_path=state["core_path"],
            concurrency=concurrency,
            tcp_timeout=tcp_timeout,
            tunnel_timeout=tunnel_timeout,
            tunnel_workers=tunnel_workers,
            excluded_countries=excluded,
            allowed_countries=allowed,
            exclude_hosting=bool(exclude_hosting_var.get()),
            stage3_cap=stage3_cap,
            max_per_host_port=max_per_host,
            hunt_clean_target=hunt_clean,
            output_dir=output_var.get(),
            log=log,
            on_result=lambda res: ui_queue.put(("result", res)),
            on_progress=lambda d, t, ph: ui_queue.put(
                ("progress", (d, t, ph))),
            on_funnel=lambda f: ui_queue.put(("funnel", f)))
        state["scanner"] = scanner

        def worker():
            try:
                links = collect_links(lines, log=log)
                # List first, delete duplicates, THEN test: aggressive
                # pre-scan dedup before any network test.
                configs, prescan = prepare_configs(
                    links, max_per_host_port=max_per_host, log=log)
                if configs:
                    scanner.run(configs, prescan_stats=prescan)
                else:
                    log("No supported configs found.")
            except Exception as exc:
                log("Scan error: %s" % exc)
            finally:
                ui_queue.put(("scan_done", None))

        threading.Thread(target=worker, daemon=True).start()

    def stop_scan():
        if state["scanner"]:
            state["scanner"].stop()
            status_var.set("Stopping...")
            log("Stopping... results found so far are already saved.")

    log("Ready (%s). Top toolbar: ⚡ Add Free Config Sources (one click "
        "adds %d preset subs + %d extra sources + %d configs) / "
        "➕ Add Subscription Links... / ▶ Scan All Saved Subs."
        % (APP_VERSION, len(PRESET_SOURCES), len(EXTRA_FREE_SOURCES),
           len(PRESET_CONFIGS)))
    log("Loaded %d saved subscription(s). Fast defaults: TCP concurrency "
        "200, TCP timeout 2s, 10 tunnel workers. Subscriptions and "
        "Settings are in their own tabs — this Scan tab stays clean."
        % len(state["subscriptions"]))
    if state["core_path"]:
        log("sing-box core ready (%s): %s — saved for future versions, "
            "no download needed."
            % (bundled_core_version(), state["core_path"]))
    else:
        log(missing_core_message())
    log("Pre-scan dedup first: full list is parsed and duplicates "
        "deleted before any test. Then 3-stage funnel: Stage 1 works?, "
        "Stage 2 Muse country? (no network), Stage 3 muse.ai/auth "
        "tests ONLY for survivors, likeliest-clean first, hunting "
        "until 5 clean found (Settings).")
    log("WARP: press ☁ Add WARP (free) for one free Cloudflare WARP "
        "account (registered once, cached in warp.json, tested like "
        "other configs, exported as warp.conf + WARP_v2rayN.json for "
        "v2rayN). Its exit country is the nearest Cloudflare location "
        "and may not be a Muse country.")
    log("Clean vs risky: muse.ai homepage 200 does NOT prove login "
        "works. Try Muse_Usable_Clean.txt first; risky datacenter IPs "
        "usually give 'something went wrong'. Exclude hosting/proxy "
        "IPs is ON by default. A REPORT.txt note is written to the "
        "output folder when the scan finishes.")
    root.after(80, poll_queue)

    return {
        "root": root, "toolbar": toolbar, "notebook": notebook,
        "scan_tab": scan_tab, "subs_tab": subs_tab,
        "settings_tab": settings_tab, "saved_count_var": saved_count_var,
        "free_btn": free_btn, "warp_btn": warp_btn, "add_btn": add_btn,
        "discover_btn": discover_btn, "scan_after_var": scan_after_var,
        "scan_saved_btn": scan_saved_btn, "scan_btn": scan_btn,
        "stop_btn": stop_btn, "subs_table": subs_table,
        "table": table, "links_text": links_text, "log_text": log_text,
        "core_pill": core_pill, "status_var": status_var,
        "counts_var": counts_var, "state": state,
        "concurrency_var": concurrency_var, "timeout_var": timeout_var,
        "tunnel_workers_var": tunnel_workers_var,
        "tunnel_timeout_var": tunnel_timeout_var,
        "funnel_var": funnel_var, "stage3_cap_var": stage3_cap_var,
        "max_per_host_var": max_per_host_var,
        "hunt_clean_var": hunt_clean_var,
        "exclude_hosting_var": exclude_hosting_var,
    }


def run_gui():
    import tkinter as tk
    root = tk.Tk()
    build_gui(root)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
