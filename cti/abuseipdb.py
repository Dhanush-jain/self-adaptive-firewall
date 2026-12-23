
import ipaddress
import json
import os
import queue
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_TTL = 21600
CACHE_LIMIT = 4096
MAX_PENDING = 16
MAX_PER_WINDOW = 3
MAX_DAILY_REQUESTS = 900

def public_ipv4(value):
    try:
        ip = ipaddress.ip_address(value)
        if ip.version == 4 and ip.is_global and not ip.is_multicast:
            return str(ip)
    except (ValueError, TypeError):
        pass
    return None

def parse_allowlist(value):
    return tuple(ipaddress.ip_network(item.strip(), strict=False)
                 for item in value.split(",") if item.strip())

def is_protected(value, networks):
    try:
        ip = ipaddress.ip_address(value)
        return (ip.version != 4 or ip.is_loopback or ip.is_unspecified
                or ip.is_multicast or ip.is_link_local
                or str(ip) == "255.255.255.255"
                or any(ip in network for network in networks))
    except (ValueError, TypeError):
        return True

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch_reputation(ip, key):
    req = Request(API_URL + "?" + urlencode({"ipAddress": ip, "maxAgeInDays": 30}),
                  headers={"Key": key, "Accept": "application/json"}, method="GET")
    with build_opener(NoRedirect()).open(req, timeout=4) as response:
        data = json.loads(response.read(256000))["data"]
    if data.get("ipAddress") != ip:
        raise ValueError("Mismatched response IP")
    score, reports = data["abuseConfidenceScore"], data["totalReports"]
    if type(score) is not int or not 0 <= score <= 100 or type(reports) is not int or reports < 0:
        raise ValueError("Invalid reputation response")
    return {"score": score, "reports": reports, "country": data.get("countryCode"),
            "last_reported": data.get("lastReportedAt")}

class CTIService:
    def __init__(self, key=None, fetcher=fetch_reputation, daily_limit=MAX_DAILY_REQUESTS):
        self.key = (os.getenv("ABUSEIPDB_API_KEY", "") if key is None else key).strip()
        self.enabled = bool(self.key)
        self.fetcher = fetcher
        self.daily_limit = min(MAX_DAILY_REQUESTS, max(1, int(daily_limit)))
        self.day = datetime.now(timezone.utc).date()
        self.requests_today = 0
        self.blocked_until = 0
        self.cache = OrderedDict()
        self.pending = set()
        self.errors = 0
        self.last_error = None
        self.last_success = None
        self.lock = threading.Lock()
        self.queue = queue.Queue(maxsize=MAX_PENDING)
        if self.enabled:
            threading.Thread(target=self._worker, daemon=True, name="cti-worker").start()

    def _reset_day(self):
        day = datetime.now(timezone.utc).date()
        if day != self.day:
            self.day, self.requests_today = day, 0

    def _worker(self):
        while True:
            ip = self.queue.get()
            try:
                with self.lock:
                    self._reset_day()
                    if self.requests_today >= self.daily_limit or time.monotonic() < self.blocked_until:
                        continue
                    self.requests_today += 1
                result = self.fetcher(ip, self.key)
                now = time.time()
                with self.lock:
                    self.cache[ip] = (time.monotonic() + CACHE_TTL, dict(result, checked_at=now))
                    self.cache.move_to_end(ip)
                    while len(self.cache) > CACHE_LIMIT:
                        self.cache.popitem(last=False)
                    self.last_success, self.last_error = now, None
            except Exception as error:
                # Raw errors may contain sensitive details, so retain only a safe status.
                code = error.code if isinstance(error, HTTPError) else None
                with self.lock:
                    self.errors += 1
                    self.last_error = "HTTP " + str(code) if code else "Lookup failed"
                    self.blocked_until = time.monotonic() + (1800 if code in (401, 403, 429) else 120)
            finally:
                with self.lock:
                    self.pending.discard(ip)
                self.queue.task_done()

    def lookup(self, value, schedule=True):
        ip = public_ipv4(value)
        if ip is None:
            return {"status": "not-public-ip", "score": None}
        if not self.enabled:
            return {"status": "disabled", "score": None}
        with self.lock:
            self._reset_day()
            cached = self.cache.get(ip)
            if cached:
                if cached[0] > time.monotonic():
                    self.cache.move_to_end(ip)
                    return dict(cached[1], status="cached")
                del self.cache[ip]
            if ip in self.pending:
                return {"status": "pending", "score": None}
            if self.requests_today >= self.daily_limit:
                return {"status": "daily-budget", "score": None}
            if time.monotonic() < self.blocked_until:
                return {"status": "backoff", "score": None}
            if not schedule or len(self.pending) >= MAX_PENDING:
                return {"status": "deferred", "score": None}
            self.pending.add(ip)
            self.queue.put_nowait(ip)
            return {"status": "pending", "score": None}

    def status(self):
        with self.lock:
            self._reset_day()
            state = ("disabled" if not self.enabled else
                     "backoff" if time.monotonic() < self.blocked_until else
                     "daily-budget" if self.requests_today >= self.daily_limit else "ready")
            return {"provider": "AbuseIPDB", "enabled": self.enabled,
                    "requests_today": self.requests_today, "daily_limit": self.daily_limit,
                    "cached_ips": sum(expiry > time.monotonic() for expiry, _ in self.cache.values()),
                    "pending": len(self.pending), "errors": self.errors,
                    "last_success": self.last_success, "last_error": self.last_error, "state": state}

def enrich_sources(sources, service, protected=()):
    enriched, queries = [], 0
    for item in sources:
        row = dict(item, reasons=list(item.get("reasons", [])))
        local_risk, ip = int(item["risk_score"]), item["source_ip"]
        row["local_risk"] = local_risk
        if is_protected(ip, protected):
            info = {"status": "protected", "score": None}
        else:
            eligible = bool(public_ipv4(ip))
            info = service.lookup(ip, schedule=eligible and queries < MAX_PER_WINDOW)
            if eligible and info["status"] == "pending":
                queries += 1
        bonus = 0
        if info["status"] == "cached" and info.get("reports", 0) >= 3:
            bonus = 25 if info["score"] >= 90 else 10 if info["score"] >= 70 else 0
        row.update(cti=info, cti_bonus=bonus, risk_score=min(100, local_risk + bonus))
        if bonus:
            row["reasons"].append(f"AbuseIPDB: {info['score']}/100 from {info['reports']} reports (+{bonus})")
        enriched.append(row)
    return sorted(enriched, key=lambda row: row["risk_score"], reverse=True)

def corroborated_risk(sources):
    return max((row["risk_score"] for row in sources if row["cti_bonus"] > 0), default=0)
