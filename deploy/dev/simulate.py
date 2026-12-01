#!/usr/bin/env python3
"""Kirim event SINTETIS ke ingest-api. IP dari blok dokumentasi (RFC 5737).
Pakai: simulate.py [jumlah_per_sumber]"""
import json, random, sys, time, urllib.request, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

keys = dict(l.split("=", 1) for l in (Path(__file__).parent / ".run/sim.keys").read_text().split())
count = int(sys.argv[1]) if len(sys.argv) > 1 else 300
ips = ["203.0.113.45", "203.0.113.9", "198.51.100.23", "192.0.2.88", "192.0.2.14"]
rules = [  # level, deskripsi, mitre id, tactic
    (3, "Login berhasil", None, None), (5, "Autentikasi gagal", "T1110", "Credential Access"),
    (7, "Pemindaian web terdeteksi", "T1595", "Reconnaissance"), (10, "Percobaan directory traversal", "T1083", "Discovery"),
    (12, "Percobaan SQL injection", "T1190", "Initial Access"), (15, "Login berhasil setelah banyak gagal", "T1078", "Persistence"),
]

def when():
    return (datetime.now(timezone.utc) - timedelta(seconds=random.random() ** 2 * 86000)).isoformat()

def wazuh(host_prefix):
    level, desc, mid, tactic = random.choices(rules, weights=[40, 25, 15, 10, 7, 3])[0]
    rule = {"level": level, "description": desc, "groups": ["authentication" if "Login" in desc or "Auten" in desc else "web"]}
    if mid:
        rule["mitre"] = {"id": [mid], "tactic": [tactic]}
    return {"id": str(uuid.uuid4()), "timestamp": when(), "rule": rule,
            "agent": {"name": f"{host_prefix}-{random.randint(1, 3):02d}"}, "data": {"srcip": random.choice(ips)}}

def waf(host_prefix):
    return {"id": str(uuid.uuid4()), "event_time": when(), "severity": random.choices(["low", "medium", "high"], [60, 30, 10])[0],
            "event_category": "waf", "hostname": f"{host_prefix}-01", "source_ip": random.choice(ips),
            "message": random.choice(["Request diblokir (XSS)", "Aktivitas bot", "Request diblokir (SQLi)"])}

for name, key in keys.items():
    prefix = "a" if name.endswith("_A") else "b"
    make = waf if name.startswith("WAF") else wazuh
    events = [make(f"{prefix}-web") for _ in range(count)]
    for i in range(0, len(events), 200):
        req = urllib.request.Request("http://127.0.0.1:18001/v1/events", json.dumps(events[i:i + 200]).encode(),
                                     {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=20).read()
        time.sleep(0.1)
    print(f"{name}: {len(events)} event sintetis")
