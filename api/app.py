"""Tails Cowrie's JSON log, geolocates attacker IPs, and serves live stats + the globe page."""
import json
import os
import threading
import time
from collections import Counter, deque

import requests
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

LOG = os.getenv("COWRIE_LOG", "/cowrie-var/log/cowrie/cowrie.json")
SERVER = {"lat": float(os.getenv("SERVER_LAT", "50.11")), "lng": float(os.getenv("SERVER_LNG", "8.68"))}

lock = threading.Lock()
geo: dict[str, dict | None] = {}          # ip -> {lat, lng, country, city} or None
events: deque = deque(maxlen=300)          # recent events for the live feed
stats = {"connections": 0, "logins": 0, "commands": 0}
usernames, passwords, countries, commands = Counter(), Counter(), Counter(), Counter()
attackers: set[str] = set()


def geolocate(ips: set[str]) -> None:
    """Free ip-api.com batch lookup (100 IPs/request, ~15 requests/min, no key needed)."""
    new = [ip for ip in ips if ip not in geo]
    for i in range(0, len(new), 100):
        chunk = new[i:i + 100]
        try:
            r = requests.post(
                "http://ip-api.com/batch?fields=status,query,lat,lon,country,city",
                json=chunk, timeout=10,
            )
            for g in r.json():
                geo[g["query"]] = (
                    {"lat": g["lat"], "lng": g["lon"], "country": g["country"], "city": g.get("city", "")}
                    if g.get("status") == "success" else None
                )
        except Exception as exc:  # network hiccup: retry these IPs next round
            print("geo lookup failed:", exc)
            return
        if i + 100 < len(new):
            time.sleep(4)


def mask(ip: str | None) -> str:
    """Hide the last octet before publishing."""
    return ip.rsplit(".", 1)[0] + ".x" if ip and "." in ip else (ip or "")


def handle(e: dict) -> None:
    eid, ip = e.get("eventid", ""), e.get("src_ip")
    g = geo.get(ip)
    if eid == "cowrie.session.connect":
        stats["connections"] += 1
        attackers.add(ip)
        if g:
            countries[g["country"]] += 1
        detail = ""
    elif eid in ("cowrie.login.failed", "cowrie.login.success"):
        stats["logins"] += 1
        usernames[e.get("username", "")] += 1
        passwords[e.get("password", "")] += 1
        detail = f'{e.get("username", "")} / {e.get("password", "")}'
    elif eid == "cowrie.command.input":
        stats["commands"] += 1
        cmd = e.get("input", "")[:100]
        commands[cmd] += 1
        detail = cmd
    else:
        return
    events.append({
        "t": e.get("timestamp"),
        "type": eid.removeprefix("cowrie."),
        "ip": mask(ip),
        "geo": g,
        "detail": detail,
    })


def tail() -> None:
    pos = 0
    while True:
        try:
            with open(LOG, encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)
                if f.tell() < pos:  # log rotated
                    pos = 0
                f.seek(pos)
                chunk = f.read()
        except FileNotFoundError:
            time.sleep(3)
            continue
        # Only consume complete lines; keep a half-written last line for next time.
        complete, _, partial = chunk.rpartition("\n")
        pos += len(chunk.encode("utf-8")) - len(partial.encode("utf-8"))
        batch = []
        for line in complete.splitlines():
            try:
                batch.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        if batch:
            geolocate({e["src_ip"] for e in batch if e.get("src_ip")})
            with lock:
                for e in batch:
                    handle(e)
        time.sleep(2)


# No public /docs or /openapi.json pages: visitors only need the globe and /api/state.
app = FastAPI(title="Honeypot Attack Map", docs_url=None, redoc_url=None, openapi_url=None)


@app.on_event("startup")
def start() -> None:
    threading.Thread(target=tail, daemon=True).start()


@app.get("/api/state")
def state():
    with lock:
        return {
            "server": SERVER,
            "stats": {**stats, "unique_ips": len(attackers), "countries": len(countries)},
            "top_usernames": usernames.most_common(8),
            "top_passwords": passwords.most_common(8),
            "top_countries": countries.most_common(8),
            "top_commands": commands.most_common(8),
            "events": list(events)[-120:],
        }


app.mount("/", StaticFiles(directory="static", html=True), name="static")
