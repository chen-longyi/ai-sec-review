"""Supply-chain verification for AI-hallucinated dependencies (slopsquatting).

The core attack chain (Seth Larson, "Slopsquatting", 2025):
  AI stably invents package names -> attackers register those names ->
  developers / AI agents run ``pip install`` and get pwned.

Unlike plain "is the import in my wordlist" checks (which duplicate what the
IDE already tells you via ModuleNotFoundError), this module verifies packages
against the live PyPI registry and rates supply-chain risk.

Signals (in increasing order of confidence):
- existence on PyPI (404 = hallucinated dependency, squattable)
- registration age (<30d = possible slopsquat, <1y = verify publisher)
- monthly downloads (brand-new + zero downloads = classic squat profile)
- OSV malware database (MAL-* entry = known malicious package)

Network failures/timeouts return None per-signal so callers fall back to
offline heuristics - the tool must keep working without a connection.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional

import httpx

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/json"
PYPISTATS_RECENT_URL = "https://pypistats.org/api/packages/{name}/recent"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# Registration-age thresholds in days.
NEW_PACKAGE_DAYS = 30      # younger than this -> possible slopsquatting
YOUNG_PACKAGE_DAYS = 365   # younger than this -> verify the publisher

# A "real" package has more than this many downloads in the last 30 days.
# Below it (and brand-new) the package looks like a squat.
LOW_DOWNLOAD_THRESHOLD = 100


@dataclass
class PackageVerdict:
    """Result of a PyPI lookup plus optional downloads/OSV signals.

    Each optional signal is None when unknown (offline, API failure, or not
    yet fetched) - callers must treat None as "no evidence", never as
    "benign", and never as "malicious".
    """
    exists: bool
    age_days: Optional[int] = None             # days since earliest release
    version: Optional[str] = None
    downloads_last_month: Optional[int] = None   # pypistats last_month
    is_malicious: Optional[bool] = None           # OSV MAL-* entry present


def slopsquat_score(v: PackageVerdict) -> int:
    """Synthesize a 0-100 slopsquatting risk score (higher = more dangerous).

    Missing signals (None) are treated conservatively - they never inflate
    risk - so an offline run cannot over-report just because a lookup failed.
    """
    if not v.exists:
        return 90  # hallucinated dependency: attackers can squat it
    if v.is_malicious:
        return 100  # registered AND flagged malware - the worst case
    if v.age_days is None:
        return 0  # exists but age unknown -> no actionable signal
    if v.age_days < NEW_PACKAGE_DAYS:
        if v.downloads_last_month is not None and v.downloads_last_month < LOW_DOWNLOAD_THRESHOLD:
            return 85  # brand-new + no downloads = classic slopsquat profile
        return 60      # brand-new but has some adoption
    if v.age_days < YOUNG_PACKAGE_DAYS:
        return 40      # young package, verify publisher
    return 0           # established package


class PyPIVerifier:
    """Live PyPI verifier with in-process caching and offline fallback.

    Only the package name is sent to PyPI/pypistats/OSV - never any source
    code.
    """

    # Class-level so every instance shares lookups: the validator creates a
    # fresh analyzer (and thus a fresh PyPIVerifier) per file, and without a
    # shared cache the same package gets re-fetched hundreds of times.
    _cache: Dict[str, tuple] = {}  # name -> (ts, Optional[PackageVerdict])

    def __init__(self, timeout: float = 3.0, cache_ttl: float = 3600.0):
        self.timeout = timeout
        self.cache_ttl = cache_ttl

    def verify(self, name: str) -> Optional[PackageVerdict]:
        """Return the verdict for ``name``, or None on any failure
        (network error, timeout, unexpected response)."""
        now = time.time()
        cached = self._cache.get(name)
        if cached and now - cached[0] < self.cache_ttl:
            return cached[1]
        verdict = self._fetch(name)
        self._cache[name] = (now, verdict)
        return verdict

    def _fetch(self, name: str) -> Optional[PackageVerdict]:
        verdict = self._fetch_pypi(name)
        if verdict is None:
            return None
        if verdict.exists:
            # Extra signals are best-effort; failures leave them as None.
            verdict.downloads_last_month = self._fetch_downloads(name)
            verdict.is_malicious = self._fetch_osv_malicious(name)
        return verdict

    def _fetch_pypi(self, name: str) -> Optional[PackageVerdict]:
        # PyPI 对匿名 JSON API 限流（连续快速请求会 429），批量校验时做
        # 简单退避重试，避免把"限流"误判成"网络失败"（返回 None）。
        for attempt in range(3):
            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                    resp = client.get(PYPI_JSON_URL.format(name=name))
            except Exception:
                return None
            if resp.status_code == 429:
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        if resp.status_code == 404:
            return PackageVerdict(exists=False)
        if resp.status_code != 200:
            return None
        try:
            data = resp.json()
            times = []
            for files in data.get("releases", {}).values():
                if files:
                    times.append(files[0].get("upload_time", ""))
            earliest = min(times) if times else None
            age = None
            if earliest:
                try:
                    ts = datetime.fromisoformat(earliest.replace("Z", "+00:00"))
                    age = max(0, int((datetime.now(timezone.utc) - ts).total_seconds() // 86400))
                except ValueError:
                    pass
            return PackageVerdict(
                exists=True,
                age_days=age,
                version=data.get("info", {}).get("version"),
            )
        except Exception:
            return None

    def _fetch_downloads(self, name: str) -> Optional[int]:
        """Downloads in the last 30 days, or None on failure."""
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                resp = client.get(PYPISTATS_RECENT_URL.format(name=name))
        except Exception:
            return None
        if resp.status_code != 200:
            return None
        try:
            return resp.json().get("data", {}).get("last_month")
        except Exception:
            return None

    def _fetch_osv_malicious(self, name: str) -> Optional[bool]:
        """True if OSV has a MAL-* (malware) entry for this package, else
        False; None on failure."""
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(
                    OSV_QUERY_URL,
                    json={"package": {"name": name, "ecosystem": "PyPI"}},
                )
        except Exception:
            return None
        if resp.status_code != 200:
            return None
        try:
            vulns = resp.json().get("vulns", [])
            return any(str(v.get("id", "")).startswith("MAL-") for v in vulns)
        except Exception:
            return None
