"""Tails Cowrie's JSON log, geolocates attacker IPs, and serves live stats + the globe page."""
import glob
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
locations: dict[str, dict] = {}            # "lat,lng" -> every attacker spot ever seen, for the globe

# Limits so junk from bots can't grow memory forever (the container is capped at 200 MB).
MAX_FIELD = 64          # longest username/password/command text we keep
MAX_KEYS = 5000         # when a top-list grows past this, keep only the 1000 most common
MAX_GEO = 50000         # IP -> location cache size
MAX_IPS = 200000        # unique attacker IPs remembered
MAX_LOCS = 5000         # attacker locations kept for the globe
MAX_LOC_IPS = 1000      # distinct IPs counted per location


def clip(v) -> str:
    v = str(v or "")
    return v if len(v) <= MAX_FIELD else v[:MAX_FIELD] + "…"


def bump(counter: Counter, key: str) -> None:
    counter[key] += 1
    if len(counter) > MAX_KEYS:
        keep = counter.most_common(1000)
        counter.clear()
        counter.update(dict(keep))


def geolocate(ips: set[str]) -> None:
    """Free ip-api.com batch lookup (100 IPs/request, ~15 requests/min, no key needed)."""
    if len(geo) > MAX_GEO:
        geo.clear()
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
    """Hide the end of the address before publishing (IPv4: last octet, IPv6: all but first 3 groups)."""
    if not ip:
        return ""
    if "." in ip:
        return ip.rsplit(".", 1)[0] + ".x"
    return ":".join(ip.split(":")[:3]) + ":x"


def handle(e: dict) -> None:
    eid, ip = e.get("eventid", ""), e.get("src_ip")
    g = geo.get(ip)
    if eid == "cowrie.session.connect":
        stats["connections"] += 1
        if len(attackers) < MAX_IPS:
            attackers.add(ip)
        if g:
            bump(countries, g["country"])
        detail = ""
    elif eid in ("cowrie.login.failed", "cowrie.login.success"):
        stats["logins"] += 1
        user, pw = clip(e.get("username")), clip(e.get("password"))
        bump(usernames, user)
        bump(passwords, pw)
        detail = f"{user} / {pw}"
    elif eid == "cowrie.command.input":
        stats["commands"] += 1
        cmd = clip(e.get("input"))
        bump(commands, cmd)
        detail = cmd
    else:
        return
    if g:
        key = f"{g['lat']},{g['lng']}"
        loc = locations.get(key)
        if loc is None and len(locations) < MAX_LOCS:
            loc = locations[key] = {**g, "n": 0, "ips": set(), "first": e.get("timestamp")}
        if loc is not None:
            loc["n"] += 1
            loc["last"] = e.get("timestamp")
            if len(loc["ips"]) < MAX_LOC_IPS:
                loc["ips"].add(ip)
    events.append({
        "t": e.get("timestamp"),
        "type": eid.removeprefix("cowrie."),
        "ip": mask(ip),
        "geo": g,
        "detail": detail,
    })


def ingest(lines) -> None:
    batch = []
    for line in lines:
        try:
            batch.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    if batch:
        geolocate({e["src_ip"] for e in batch if e.get("src_ip")})
        with lock:
            for e in batch:
                handle(e)


def backfill() -> None:
    """On startup, count the older daily logs Cowrie rotated away (cowrie.json.YYYY-MM-DD), oldest first."""
    for path in sorted(glob.glob(LOG + ".*")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                ingest(f.read().splitlines())
        except OSError as exc:
            print("skipping", path, exc)


def tail() -> None:
    backfill()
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
        ingest(complete.splitlines())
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
            "locations": [
                {k: v for k, v in loc.items() if k != "ips"} | {"ips": len(loc["ips"])}
                for loc in locations.values()
            ],
        }


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


app.mount("/", StaticFiles(directory="static", html=True), name="static")
