#!/usr/bin/env python3
"""
drift_detector.py — Config Drift Detection for Juniper Mist Wired Assurance

Detects switches where configuration changes were committed via CLI (out-of-band)
rather than through the Mist cloud (netconf), indicating operators are bypassing
the orchestration layer. This is a leading indicator of:
  - Operational risk from untracked changes
  - Customer distrust of the cloud-managed workflow
  - Future escalations when CLI changes conflict with cloud pushes

Signal: SW_CONFIGURED events, bucketed by `commit_method`:
  - netconf => cloud-committed (good)
  - cli     => drift (investigate)

Architecture: Runs entirely locally against the Mist REST API. No MCP, no
external AI, no customer data leaves the environment.

Usage:
    python drift_detector.py --org-id <uuid> --cloud <cloud_name>
    python drift_detector.py --org-id <uuid> --cloud global01 --days 7
    python drift_detector.py --orgs-file orgs.json --all
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import requests

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_WINDOW_DAYS = 7
DEFAULT_PAGE_LIMIT = 1000
REQUEST_TIMEOUT = 30
MAX_RETRIES = 3
RETRY_BACKOFF = 2.0

# Phase 3: SLE correlation settings
SLE_PRE_WINDOW_SECONDS  = 4 * 3600   # 4-hour pre-window — wider baseline reduces false positives from quiet hours
SLE_POST_WINDOW_SECONDS = 2 * 3600   # 2-hour post-window — narrower so chronic activity doesn't dominate
SLE_COMMIT_BUCKET_SKIP_SECONDS = 3600  # skip the hour the commit landed in (devices reload, transient noise)
SLE_WINDOW_SECONDS = 3600            # legacy: kept for backwards compat; no longer used in new logic
SLE_MIN_SAMPLES = 2                  # need at least 2 non-null samples per window
SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD = 6  # absolute floor: post-pre delta in user-minutes must
                                             # exceed this. Raised from 2 → 6 because 2-3 user-min
                                             # bursts are within typical baseline noise (median weekly
                                             # value of `degraded` for many metrics is 5-6 user-min/hr).
SLE_CLASSIFIER_ACTIVITY_RELATIVE_THRESHOLD = 1.5  # post must also be ≥ 1.5× pre. Catches the
                                             # common "pre was a quiet hour, post is a normal hour"
                                             # false positive — both flat-noise comparisons fail this.
SLE_CORRELATION_WORKERS = 8                  # concurrent SLE API calls
SLE_DEGRADED_TIME_THRESHOLD_SECONDS = 120    # deprecated — superseded by classifier-delta gate
SLE_MIN_SAMPLES = 2                          # need at least 2 non-null samples per window
SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD = 2  # post - pre must exceed this to open gate.
                                             # Rationale: post > pre alone would let tiny
                                             # jumps (0→1) fire; requiring a delta of ≥2
                                             # filters pre-existing chronic activity
                                             # (pre=27,post=27 = 0 delta, not correlation)
                                             # while keeping new activity (pre=0,post=57)
                                             # firing as expected.

# Empirically-verified Wired SLE metric names (validated via MCP 2026-04-10).
# Endpoint: /sites/{site_id}/sle/switch/{device_id}/metric/{name}/summary-trend
# where device_id = "00000000-0000-0000-1000-{normalized_mac}"
#
# Each metric has different units and directionality — the API response's
# `y_label` confirms the unit. Without per-metric handling, a single
# threshold produces false positives (e.g. switch-health-v2
# is "severity" 1.5–2.0 range where higher=worse, not a [0,1] score).
#
# Fields:
#   y_label:        Mist's own unit label (for display)
#   direction:      "higher_is_worse" or "lower_is_worse"
#   threshold_type: "relative" (% change) or "absolute" (raw delta)
#   threshold:      Magnitude at which the value signal fires
#
# Metric-name convention note: this file uses the v4/v2 variants (matching
# the /insights/sites-sle API). The summary-trend endpoint accepts both the
# legacy names (switch-stc, switch-bandwidth) and the v4/v2 names, verified
# via MCP. Staying on v4/v2 keeps health_watchdog.py and drift_detector.py
# aligned on metric naming.
#
# Thresholds/y_labels verified against real responses:
#   switch-stc-v4       → y_label=attempts, value is success-ratio in [0,1],
#                         behaves identically to legacy switch-stc
#   switch-bandwidth-v2 → y_label=%, value is fractional utilization
#                         (0.0005 = 0.05% — very small), absolute threshold
#                         at 0.01 = 1 percentage-point jump in utilization
WIRED_SLE_METRIC_CONFIG: dict[str, dict[str, Any]] = {
    "switch-health-v2":     {"y_label": "severity",
                              "direction": "higher_is_worse",
                              "threshold_type": "relative", "threshold": 0.05},
    "switch-throughput":    {"y_label": "Mbps",
                              "direction": "lower_is_worse",
                              "threshold_type": "relative", "threshold": 0.15},
    "switch-stc-v4":        {"y_label": "attempts",
                              "direction": "lower_is_worse",
                              "threshold_type": "absolute", "threshold": 0.05},
    "switch-bandwidth-v2":  {"y_label": "%",
                              "direction": "higher_is_worse",
                              "threshold_type": "absolute", "threshold": 0.01},
}
WIRED_SLE_METRICS = tuple(WIRED_SLE_METRIC_CONFIG.keys())

# Mist cloud API base URLs — keyed by short name used in orgs.json
CLOUD_BASES: dict[str, str] = {
    "global01": "https://api.mist.com/api/v1",
    "global02": "https://api.gc1.mist.com/api/v1",
    "global03": "https://api.ac2.mist.com/api/v1",
    "global04": "https://api.gc2.mist.com/api/v1",
    "global05": "https://api.gc4.mist.com/api/v1",
    "eu01":     "https://api.eu.mist.com/api/v1",
    "eu02":     "https://api.gc3.mist.com/api/v1",
    "apac01":   "https://api.ac5.mist.com/api/v1",
    "apac02":   "https://api.ac6.mist.com/api/v1",
    "awseast":  "https://api.mistsys.com/api/v1",
}

# Drift severity thresholds (fraction of switches with CLI commits in window)
THRESHOLD_HEALTHY  = 0.05   # < 5% => healthy
THRESHOLD_WATCH    = 0.20   # 5–20% => watch
# >= 20% => at risk

logger = logging.getLogger("drift_detector")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class SLECorrelation:
    """Pre/post SLE comparison around a drift event for one metric."""
    metric: str                            # "switch-health-v2" | "switch-throughput" | "switch-stc-v4" | "switch-bandwidth-v2"
    y_label: str = ""                      # unit label from Mist (e.g. "Mbps", "severity")

    # Value-based signal
    pre_avg: float | None = None           # avg of non-null value samples in pre-window
    post_avg: float | None = None          # avg of non-null value samples in post-window
    value_delta: float | None = None       # post - pre (sign depends on metric)
    value_triggered: bool = False          # did the value signal fire for this metric?

    # Top-level SLE `degraded` series (raw sum, units vary by metric — see y_label)
    # Historical name was `*_seconds`; kept for backward compat but semantically
    # this is a sum of the top-level sle.samples.degraded array, which is NOT
    # always seconds — it's "user-minutes" for throughput/bandwidth, "attempts"
    # for STC, etc. See _extract_sle_series.
    pre_degraded_seconds: float = 0.0
    post_degraded_seconds: float = 0.0
    degraded_delta_seconds: float = 0.0
    degraded_triggered: bool = False       # did the degraded-delta signal fire? (unused since classifier gate took over)

    # Classifier-level activity signal (current primary gate).
    # Sum of `degraded` across all classifiers in each window. Non-zero in
    # the post-window means Mist observed real activity on at least one
    # failure mode (cable issues, MAC limit violations, RADIUS rejects, etc.).
    pre_classifier_activity: float = 0.0
    post_classifier_activity: float = 0.0

    # Shared
    pre_samples: int = 0
    post_samples: int = 0
    status: str = "insufficient_data"      # "correlated" | "no_impact" | "insufficient_data" | "error"
    confidence: str = "none"               # "high" (both signals) | "low" (one signal) | "none"
    trigger_reason: str | None = None      # human-readable: which signal(s) fired
    top_classifier: str | None = None      # dominant degradation driver in post-window
    error: str | None = None               # populated when status=="error"


@dataclass
class SwitchDrift:
    """Per-switch drift summary."""
    mac: str
    name: str = ""
    site_id: str = ""
    site_name: str = ""
    model: str = ""
    cli_commits: int = 0
    netconf_commits: int = 0
    last_cli_commit: str | None = None      # ISO-8601
    last_netconf_commit: str | None = None  # ISO-8601
    cli_users: dict[str, int] = field(default_factory=dict)      # user -> count
    last_cli_user: str | None = None        # user on most recent CLI commit
    last_cli_diff: str | None = None        # config_diff text from most recent CLI event
    last_cli_comment: str | None = None     # commit_comment / commit_log from most recent CLI event
    sle_correlations: list[SLECorrelation] = field(default_factory=list)

    @property
    def has_sle_impact(self) -> bool:
        """True if any SLE metric correlated with a degradation."""
        return any(c.status == "correlated" for c in self.sle_correlations)

    @property
    def has_high_confidence_sle_impact(self) -> bool:
        """True if any SLE metric correlated with both signals firing."""
        return any(
            c.status == "correlated" and c.confidence == "high"
            for c in self.sle_correlations
        )

    @property
    def total_commits(self) -> int:
        return self.cli_commits + self.netconf_commits

    @property
    def drift_ratio(self) -> float:
        if self.total_commits == 0:
            return 0.0
        return self.cli_commits / self.total_commits

    @property
    def has_drift(self) -> bool:
        return self.cli_commits > 0


@dataclass
class OrgDriftReport:
    """Org-level drift roll-up."""
    org_id: str
    org_name: str
    cloud: str
    window_days: int
    window_start: str
    window_end: str
    total_switches: int = 0
    switches_with_drift: int = 0
    total_cli_commits: int = 0
    total_netconf_commits: int = 0
    switches: list[SwitchDrift] = field(default_factory=list)

    @property
    def drift_ratio(self) -> float:
        if self.total_switches == 0:
            return 0.0
        return self.switches_with_drift / self.total_switches

    @property
    def switches_with_sle_impact(self) -> int:
        return sum(1 for s in self.switches if s.has_sle_impact)

    @property
    def switches_with_high_confidence_sle_impact(self) -> int:
        return sum(1 for s in self.switches if s.has_high_confidence_sle_impact)

    @property
    def severity(self) -> str:
        # Ratio-only severity (SLE correlation removed — produced too many
        # false positives from quiet pre-windows vs normal-noisy post-windows).
        # Three tiers based purely on what fraction of switches drifted:
        #   suffering = >= 20% of switches have CLI commits (significant
        #               manual deviation from templates)
        #   watch     = 5-20% (notable activity worth a TAM review)
        #   healthy   = < 5% (occasional one-off, normal)
        r = self.drift_ratio
        if r >= THRESHOLD_WATCH:    # default 0.20
            return "suffering"
        if r >= THRESHOLD_HEALTHY:  # default 0.05
            return "watch"
        return "healthy"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["drift_ratio"] = round(self.drift_ratio, 4)
        d["severity"] = self.severity
        d["switches_with_sle_impact"] = self.switches_with_sle_impact
        d["switches_with_high_confidence_sle_impact"] = self.switches_with_high_confidence_sle_impact
        # flatten per-switch computed fields
        for i, sw in enumerate(self.switches):
            d["switches"][i]["drift_ratio"] = round(sw.drift_ratio, 4)
            d["switches"][i]["total_commits"] = sw.total_commits
            d["switches"][i]["has_sle_impact"] = sw.has_sle_impact
            d["switches"][i]["has_high_confidence_sle_impact"] = sw.has_high_confidence_sle_impact
        return d


# ---------------------------------------------------------------------------
# Mist API client
# ---------------------------------------------------------------------------

class MistClient:
    """Minimal Mist REST client scoped to what drift detection needs."""

    def __init__(self, base_url: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Token {token}",
            "Content-Type": "application/json",
        })
        # Simple call counter for debug instrumentation. The watchdog reads
        # this after analyze_org to attribute drift cost in its per-org
        # breakdown. Not used by drift_detector itself.
        self.api_call_count = 0

    def _get(self, path: str, params: dict | None = None) -> dict | list:
        url = f"{self.base_url}{path}"
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                self.api_call_count += 1
                resp = self.session.get(url, params=params, timeout=REQUEST_TIMEOUT)
                if resp.status_code == 429:
                    wait = RETRY_BACKOFF ** attempt
                    logger.warning("Rate limited on %s, sleeping %.1fs", path, wait)
                    time.sleep(wait)
                    continue
                resp.raise_for_status()
                return resp.json()
            except requests.RequestException as e:
                if attempt == MAX_RETRIES:
                    logger.error("GET %s failed after %d attempts: %s", path, attempt, e)
                    raise
                time.sleep(RETRY_BACKOFF ** attempt)
        raise RuntimeError("unreachable")

    def get_org(self, org_id: str) -> dict:
        return self._get(f"/orgs/{org_id}")  # type: ignore[return-value]

    def list_org_switches(self, org_id: str) -> list[dict]:
        """
        Inventory of switches for the org (cursor paginated).

        Note: the org-level inventory-search endpoint does NOT return the
        `mist_configured` field, so we cannot filter here. Drift candidates
        get verified via the site-scoped device endpoint in analyze_org().
        """
        switches: list[dict] = []
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {"type": "switch", "limit": DEFAULT_PAGE_LIMIT}
            if cursor:
                params["next_cursor"] = cursor
            data = self._get(f"/orgs/{org_id}/inventory/search", params=params)
            if isinstance(data, dict):
                switches.extend(data.get("results", []))
                cursor = data.get("next_cursor")
                if not cursor:
                    break
            else:
                break
        return switches

    def get_site_device(self, site_id: str, mac: str) -> dict:
        """
        Fetch full device record for a switch at a specific site.
        The device_id is constructed from the normalized MAC:
            00000000-0000-0000-1000-<12-char-mac>
        This endpoint returns the `mist_configured` field, which the
        org-level inventory-search endpoint does not.
        """
        normalized = _normalize_mac(mac)
        device_id = f"00000000-0000-0000-1000-{normalized}"
        return self._get(f"/sites/{site_id}/devices/{device_id}")  # type: ignore[return-value]

    def list_sites(self, org_id: str) -> list[dict]:
        data = self._get(f"/orgs/{org_id}/sites")
        return data if isinstance(data, list) else []

    def get_switch_sle_trend(
        self,
        site_id: str,
        mac: str,
        metric: str,
        start: int,
        end: int,
    ) -> dict:
        """
        Fetch the switch-scoped SLE summary-trend for one metric and window.

        Endpoint (verified via MCP 2026-04-10):
            GET /sites/{site_id}/sle/switch/{device_id}/metric/{metric}/summary-trend
                ?start={epoch}&end={epoch}&interval=600

        The scope_id must be the device_id format, not the raw MAC:
            device_id = "00000000-0000-0000-1000-{normalized_mac}"

        interval=600 requests 10-minute sample buckets. A 1h pre/post window
        at 600s bucketing yields up to 6 samples per side.

        Response shape:
            {
              "sle": {
                "name": "switch-throughput",
                "interval": 3600,
                "samples": {
                  "value": [0.05, 0.04, ...],       # one point per interval
                  "degraded": [0, 0, ...],
                  "total": [...]
                }
              },
              "classifiers": [ ... ],    # per-classifier degradation breakdown
              "start": ..., "end": ...
            }
        """
        normalized = _normalize_mac(mac)
        device_id = f"00000000-0000-0000-1000-{normalized}"
        path = (f"/sites/{site_id}/sle/switch/{device_id}"
                f"/metric/{metric}/summary-trend")
        # interval=600: explicit 10-minute sample buckets. This is Mist's
        # observed default but making it explicit guards against server-side
        # default changes and device-specific defaults (some metrics list
        # 10m and 1h as valid intervals — a 1h default would produce 1
        # sample per hour-long window and land everything in
        # insufficient_data).
        params = {"start": start, "end": end, "interval": 600}
        return self._get(path, params=params)  # type: ignore[return-value]

    def search_sw_configured_events(
        self,
        org_id: str,
        duration: str,
    ) -> Iterable[dict]:
        """
        Yield SW_CONFIGURED events in the window. Uses org-level device-events
        search with Mist's native `duration` syntax (e.g. "7d", "1d", "24h").
        Cursor-paginated.
        """
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {
                "type": "SW_CONFIGURED",
                "duration": duration,
                "limit": DEFAULT_PAGE_LIMIT,
            }
            if cursor:
                params["next_cursor"] = cursor
            data = self._get(f"/orgs/{org_id}/devices/events/search", params=params)
            if not isinstance(data, dict):
                return
            for ev in data.get("results", []):
                yield ev
            cursor = data.get("next_cursor")
            if not cursor:
                return


# ---------------------------------------------------------------------------
# Core detection logic
# ---------------------------------------------------------------------------

def _iso(ts: int | float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _normalize_mac(mac: str | None) -> str:
    """
    Canonicalize a MAC to lowercase, separator-free form.
    Mist's inventory returns MACs like 'ac:a0:9d:7a:da:80' while the
    device-events API returns them as 'aca09d7ada80'. Without normalization
    the bucketing loop silently drops every event.
    """
    if not mac:
        return ""
    return "".join(c for c in mac.lower() if c in "0123456789abcdef")


def _extract_sle_series(response: dict) -> tuple[list[float], list[float], str]:
    """
    Pull three pieces out of a summary-trend response:
      - value samples (non-null), one per interval
      - degraded samples (non-null, in seconds — Mist SLE degraded is per-interval seconds)
      - y_label (Mist's own unit label for the value series)

    Response shape (verified via MCP, multiple orgs):
      {"data": {"sle": {"y_label": "Mbps",
                        "samples": {"value": [...], "degraded": [...]}}}}

    Some callers see the outer {"data": ...} wrapper (MCP abstraction), the
    raw REST call returns the inner object directly. We handle both.
    """
    if not isinstance(response, dict):
        return [], [], ""
    inner = response.get("data") if isinstance(response.get("data"), dict) else response
    sle = inner.get("sle") if isinstance(inner, dict) else None
    if not isinstance(sle, dict):
        return [], [], ""
    y_label = sle.get("y_label", "") or ""
    samples = sle.get("samples")
    if not isinstance(samples, dict):
        return [], [], y_label

    raw_values = samples.get("value") if isinstance(samples.get("value"), list) else []
    raw_degraded = samples.get("degraded") if isinstance(samples.get("degraded"), list) else []

    values = [float(v) for v in raw_values if isinstance(v, (int, float))]
    degraded = [float(d) for d in raw_degraded if isinstance(d, (int, float))]

    return values, degraded, y_label


def _classifier_activity(response: dict) -> float:
    """
    Sum the `degraded` values across every classifier in a summary-trend
    response. Returns the total post-window activity across all classifiers.

    Why this over top-level `sle.degraded`: the top-level degraded field can
    equal `total` numerically while `value` is 0 (seen on switch-stc where
    all attempts succeed) — confusing. The classifier-level view is more
    reliable: non-zero on any classifier means Mist observed real activity
    on that specific failure mode.

    Unit varies by metric (attempts for switch-stc, user-minutes for
    switch-throughput/bandwidth, etc.) per the y_label on each classifier.
    We don't interpret the unit — we just check if it's non-zero, which
    is unit-safe.
    """
    if not isinstance(response, dict):
        return 0.0
    inner = response.get("data") if isinstance(response.get("data"), dict) else response
    classifiers = inner.get("classifiers") if isinstance(inner, dict) else None
    if not isinstance(classifiers, list):
        return 0.0
    total = 0.0
    for c in classifiers:
        if not isinstance(c, dict):
            continue
        samples = c.get("samples", {})
        degraded = samples.get("degraded") if isinstance(samples, dict) else None
        if not isinstance(degraded, list):
            continue
        total += sum(float(v) for v in degraded if isinstance(v, (int, float)))
    return total


def _extract_top_classifier(response: dict) -> str | None:
    """
    Return the name of the classifier with the highest `degraded` sum,
    or None if no classifier accumulated any activity.

    Unit is metric-dependent (see _classifier_activity). We use the raw
    `degraded` values to rank — the one with the most activity in the
    post-window is the best-guess root cause signal.
    """
    if not isinstance(response, dict):
        return None
    inner = response.get("data") if isinstance(response.get("data"), dict) else response
    classifiers = inner.get("classifiers") if isinstance(inner, dict) else None
    if not isinstance(classifiers, list):
        return None
    best_name: str | None = None
    best_total: float = 0.0
    for c in classifiers:
        if not isinstance(c, dict):
            continue
        samples = c.get("samples", {})
        degraded = samples.get("degraded") if isinstance(samples, dict) else None
        if not isinstance(degraded, list):
            continue
        total = sum(float(v) for v in degraded if isinstance(v, (int, float)))
        if total > best_total:
            best_total = total
            best_name = c.get("name")
    return best_name


def _evaluate_value_signal(
    pre_avg: float,
    post_avg: float,
    config: dict[str, Any],
) -> tuple[bool, float]:
    """
    Apply per-metric directionality and threshold to decide if the value
    signal fires. Returns (triggered, delta).

    Directions:
      "lower_is_worse": triggered when post drops vs pre (throughput, stc)
      "higher_is_worse": triggered when post rises vs pre (health severity, bandwidth utilization)

    Threshold types:
      "absolute": abs(delta) >= threshold
      "relative": abs(delta) / max(abs(pre), epsilon) >= threshold
    """
    delta = post_avg - pre_avg
    direction = config["direction"]
    threshold_type = config["threshold_type"]
    threshold = config["threshold"]

    # Sign check: did the value move in the *bad* direction?
    moved_badly = (
        (direction == "lower_is_worse" and delta < 0) or
        (direction == "higher_is_worse" and delta > 0)
    )
    if not moved_badly:
        return False, delta

    # Magnitude check
    magnitude = abs(delta)
    if threshold_type == "relative":
        denom = max(abs(pre_avg), 1e-9)
        exceeded = (magnitude / denom) >= threshold
    else:  # absolute
        exceeded = magnitude >= threshold

    return exceeded, delta


def correlate_one_metric(
    client: MistClient,
    switch: SwitchDrift,
    metric: str,
    event_ts: float,
    window_seconds: int = SLE_WINDOW_SECONDS,  # legacy, ignored
) -> SLECorrelation:
    """
    Query pre/post SLE for a single switch+metric around a drift event.

    Window strategy (revised to reduce false positives):
      - Pre-window:  4 hours BEFORE the commit (wider baseline → less sensitive
                     to one quiet hour being misread as "healthy baseline")
      - Skip:        the 1-hour bucket containing the commit (devices may be
                     reloading; transient noise inflates either side)
      - Post-window: 2 hours AFTER the commit-bucket
                     (narrower → chronic activity doesn't dominate; we want
                     to catch the immediate post-commit blast radius)

    Two gates must both fire before correlation is reported:
      (1) absolute floor:  post − pre ≥ SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD
      (2) relative gate:   post ≥ pre × SLE_CLASSIFIER_ACTIVITY_RELATIVE_THRESHOLD

    The combined gates eliminate the common "pre was a quiet hour by chance,
    post is just normal-noisy" false positive (e.g. pre=0, post=3 user-min:
    passes old gate of "delta ≥ 2" but fails the absolute floor of 6).
    """
    corr = SLECorrelation(metric=metric)
    config = WIRED_SLE_METRIC_CONFIG.get(metric)
    if not config:
        corr.status = "error"
        corr.error = f"unknown metric: {metric}"
        return corr

    event_ts_int = int(event_ts)
    # Asymmetric windows skipping the commit bucket itself:
    # [pre_start ............ pre_end]  [SKIP commit hour]  [post_start ........ post_end]
    pre_end     = event_ts_int
    pre_start   = pre_end - SLE_PRE_WINDOW_SECONDS
    post_start  = event_ts_int + SLE_COMMIT_BUCKET_SKIP_SECONDS
    post_end    = post_start + SLE_POST_WINDOW_SECONDS

    try:
        pre_resp = client.get_switch_sle_trend(
            switch.site_id, switch.mac, metric, pre_start, pre_end
        )
        post_resp = client.get_switch_sle_trend(
            switch.site_id, switch.mac, metric, post_start, post_end
        )
    except Exception as e:
        corr.status = "error"
        corr.error = str(e)
        return corr

    pre_values, pre_degraded, y_label = _extract_sle_series(pre_resp)
    post_values, post_degraded, _ = _extract_sle_series(post_resp)

    corr.y_label = y_label
    corr.pre_samples = len(pre_values)
    corr.post_samples = len(post_values)

    # Top-level SLE degraded sums — kept for telemetry but NOT used to gate.
    # This array's semantics are inconsistent across metrics (attempts for STC,
    # user-minutes for throughput, etc.) and on switch-stc the field can equal
    # `total` even when value=0 (i.e. all attempts succeeded).
    corr.pre_degraded_seconds = sum(pre_degraded)
    corr.post_degraded_seconds = sum(post_degraded)
    corr.degraded_delta_seconds = corr.post_degraded_seconds - corr.pre_degraded_seconds

    # CLASSIFIER ACTIVITY — primary gate signal (replaces top-level degraded).
    # Sum of `degraded` across all classifiers per window. Non-zero in post
    # window means Mist observed real activity on at least one failure mode
    # (cable issues, MAC limit violations, RADIUS rejects, etc.) — which is
    # a reliable indicator of operational impact regardless of metric units.
    corr.pre_classifier_activity = _classifier_activity(pre_resp)
    corr.post_classifier_activity = _classifier_activity(post_resp)

    # PRIMARY SIGNAL: classifier activity INCREASE (post - pre).
    # Two gates must BOTH fire to avoid false positives where one quiet
    # pre-window hour gets compared against one normal-noisy post-window hour:
    #
    #   (1) absolute floor: post − pre ≥ SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD
    #       (raised from 2 → 6 user-min so sub-baseline bursts don't fire)
    #   (2) relative gate:  post ≥ pre × SLE_CLASSIFIER_ACTIVITY_RELATIVE_THRESHOLD
    #       (catches the "chronic 4 → flat 6" case where absolute delta is
    #       met but the change isn't really material)
    classifier_delta = corr.post_classifier_activity - corr.pre_classifier_activity
    abs_gate_open = classifier_delta >= SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD
    # Relative gate: when pre is 0, require post to clear the absolute floor by itself
    # (the relative ratio is undefined). When pre > 0, require the multiplier.
    if corr.pre_classifier_activity > 0:
        rel_gate_open = (corr.post_classifier_activity
                         >= corr.pre_classifier_activity
                            * SLE_CLASSIFIER_ACTIVITY_RELATIVE_THRESHOLD)
    else:
        rel_gate_open = corr.post_classifier_activity >= SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD
    corr.degraded_triggered = abs_gate_open and rel_gate_open

    # SECONDARY SIGNAL: per-metric value comparison — GATED on classifier signal.
    # The value signal is only evaluated when BOTH classifier gates are open
    # (absolute floor + relative threshold). Rationale: if Mist sees no real
    # new classifier activity, the composite score moving is statistical
    # noise, not diagnosable impact. This rule lets Mist's own diagnostic
    # authority gate our correlation, preventing false positives.
    if corr.degraded_triggered and \
       len(pre_values) >= SLE_MIN_SAMPLES and len(post_values) >= SLE_MIN_SAMPLES:
        corr.pre_avg = sum(pre_values) / len(pre_values)
        corr.post_avg = sum(post_values) / len(post_values)
        corr.value_triggered, corr.value_delta = _evaluate_value_signal(
            corr.pre_avg, corr.post_avg, config
        )
    elif len(pre_values) >= SLE_MIN_SAMPLES and len(post_values) >= SLE_MIN_SAMPLES:
        # Still compute the value averages for display (so `no_impact` rows
        # can show the observed drift), but don't trigger on it.
        corr.pre_avg = sum(pre_values) / len(pre_values)
        corr.post_avg = sum(post_values) / len(post_values)
        _, corr.value_delta = _evaluate_value_signal(
            corr.pre_avg, corr.post_avg, config
        )
        # value_triggered stays False — gate was closed.

    # Combine with OR logic
    if corr.degraded_triggered or corr.value_triggered:
        corr.status = "correlated"
        # Confidence: high when both independent signals agree, low when only one fires
        corr.confidence = "high" if (corr.degraded_triggered and corr.value_triggered) else "low"
        reasons: list[str] = []
        if corr.degraded_triggered:
            delta = corr.post_classifier_activity - corr.pre_classifier_activity
            reasons.append(
                f"classifier activity +{delta:.0f} "
                f"(pre={corr.pre_classifier_activity:.0f}, "
                f"post={corr.post_classifier_activity:.0f})"
            )
        if corr.value_triggered and corr.value_delta is not None:
            reasons.append(f"value {corr.value_delta:+.3f} {y_label}")
        corr.trigger_reason = " & ".join(reasons)
        corr.top_classifier = _extract_top_classifier(post_resp)
    elif len(pre_values) < SLE_MIN_SAMPLES or len(post_values) < SLE_MIN_SAMPLES:
        # No value data AND no classifier activity => truly insufficient
        corr.status = "insufficient_data"
    else:
        corr.status = "no_impact"
    return corr


def correlate_drift_with_sle(
    client: MistClient,
    org_id: str,
    switches: list[SwitchDrift],
    workers: int = SLE_CORRELATION_WORKERS,
) -> None:
    """
    For each drifted switch with a last_cli_commit timestamp, fan out SLE
    correlation queries across all Wired SLE metrics in parallel. Mutates
    switches in place by populating `sle_correlations`.
    """
    tasks: list[tuple[SwitchDrift, str, float]] = []
    skipped = 0
    for sw in switches:
        if not sw.has_drift:
            continue
        if not sw.site_id or not sw.last_cli_commit:
            skipped += 1
            continue
        try:
            event_ts = datetime.fromisoformat(sw.last_cli_commit).timestamp()
        except ValueError:
            skipped += 1
            continue
        for metric in WIRED_SLE_METRICS:
            tasks.append((sw, metric, event_ts))

    if skipped:
        logger.info("  skipped SLE correlation on %d switch(es) missing site_id or timestamp",
                    skipped)
    if not tasks:
        return

    logger.info("  correlating %d drift event(s) × %d metric(s) = %d API calls "
                "(parallelized %d ways)...",
                len(tasks) // len(WIRED_SLE_METRICS), len(WIRED_SLE_METRICS),
                len(tasks) * 2, workers)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {
            ex.submit(correlate_one_metric, client, sw, metric, ts): (sw, metric)
            for sw, metric, ts in tasks
        }
        for fut in as_completed(futures):
            sw, metric = futures[fut]
            try:
                corr = fut.result()
            except Exception as e:
                corr = SLECorrelation(metric=metric, status="error", error=str(e))
            sw.sle_correlations.append(corr)

    # Summary
    correlated = sum(1 for sw in switches for c in sw.sle_correlations
                     if c.status == "correlated")
    no_impact = sum(1 for sw in switches for c in sw.sle_correlations
                    if c.status == "no_impact")
    insufficient = sum(1 for sw in switches for c in sw.sle_correlations
                       if c.status == "insufficient_data")
    errors = sum(1 for sw in switches for c in sw.sle_correlations
                 if c.status == "error")
    logger.info("  SLE correlation: %d correlated, %d no_impact, %d insufficient, %d errors",
                correlated, no_impact, insufficient, errors)

    # Verbose breakdown: per (switch, metric) pair — only emitted at DEBUG
    # level, i.e. when the CLI was run with -v/--verbose. Lets operators see
    # exactly which metrics landed in which bucket and why — particularly
    # useful for diagnosing high insufficient_data counts.
    if logger.isEnabledFor(logging.DEBUG):
        for sw in switches:
            if not sw.sle_correlations:
                continue
            sw_label = sw.name or sw.mac
            for c in sw.sle_correlations:
                # Build a terse "why" explanation per bucket
                if c.status == "correlated":
                    reason = c.trigger_reason or "threshold crossed"
                    conf = f" [{c.confidence}-conf]"
                    if c.top_classifier:
                        reason += f" · top classifier: {c.top_classifier}"
                elif c.status == "no_impact":
                    # Three cases for no_impact now:
                    # (a) no classifier activity in post-window at all
                    # (b) classifier activity unchanged or below delta threshold
                    # (c) gate opened but value signal didn't cross threshold
                    delta = c.post_classifier_activity - c.pre_classifier_activity
                    if c.post_classifier_activity == 0:
                        reason = "gate closed (no classifier activity in post-window)"
                    elif delta < SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD:
                        reason = (f"gate closed (activity steady: pre="
                                  f"{c.pre_classifier_activity:.0f}, "
                                  f"post={c.post_classifier_activity:.0f}, "
                                  f"delta={delta:+.0f} < "
                                  f"{SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD})")
                    else:
                        reason = (f"pre={c.pre_avg:.3f}→post={c.post_avg:.3f} "
                                  f"{c.y_label}, activity delta=+{delta:.0f} — "
                                  f"below value thresholds" if c.pre_avg is not None
                                  else f"activity delta=+{delta:.0f}, "
                                       f"value not evaluable")
                    conf = ""
                elif c.status == "insufficient_data":
                    # Which side was short? pre, post, or both?
                    short_sides = []
                    if c.pre_samples < SLE_MIN_SAMPLES:
                        short_sides.append(f"pre={c.pre_samples}")
                    if c.post_samples < SLE_MIN_SAMPLES:
                        short_sides.append(f"post={c.post_samples}")
                    reason = (f"need ≥{SLE_MIN_SAMPLES} samples per window, got "
                              + ", ".join(short_sides))
                    conf = ""
                else:  # error
                    reason = c.error or "unknown error"
                    conf = ""
                logger.debug("    %s · %s → %s%s (%s)",
                             sw_label, c.metric, c.status, conf, reason)


def analyze_org(
    client: MistClient,
    org_id: str,
    cloud: str,
    window_days: int = DEFAULT_WINDOW_DAYS,
    sle_correlation_enabled: bool = True,
) -> OrgDriftReport:
    """Build a drift report for a single org."""
    logger.info("Analyzing org %s on cloud %s", org_id, cloud)

    org = client.get_org(org_id)
    org_name = org.get("name", org_id)

    now = datetime.now(tz=timezone.utc)
    start_dt = now - timedelta(days=window_days)
    duration = f"{window_days}d"

    # Inventory
    switches = client.list_org_switches(org_id)
    logger.info("  found %d switches in inventory", len(switches))

    # Site name lookup
    sites = client.list_sites(org_id)
    site_name_by_id = {s["id"]: s.get("name", "") for s in sites}

    # Build per-switch record keyed by normalized MAC
    by_mac: dict[str, SwitchDrift] = {}
    for sw in switches:
        mac = _normalize_mac(sw.get("mac"))
        if not mac:
            continue
        by_mac[mac] = SwitchDrift(
            mac=mac,
            name=sw.get("name") or sw.get("hostname", ""),
            site_id=sw.get("site_id", ""),
            site_name=site_name_by_id.get(sw.get("site_id", ""), ""),
            model=sw.get("model", ""),
        )

    # Walk SW_CONFIGURED events
    cli_total = 0
    nc_total = 0
    unknown_macs: set[str] = set()

    for ev in client.search_sw_configured_events(org_id, duration):
        mac = _normalize_mac(ev.get("mac"))
        method = (ev.get("commit_method") or "").lower()
        user = (ev.get("commit_user") or "").strip() or "unknown"
        ts = ev.get("timestamp") or ev.get("ts")
        if not mac or not method:
            continue

        rec = by_mac.get(mac)
        if rec is None:
            # Event for a switch no longer in inventory — track but don't fabricate
            unknown_macs.add(mac)
            continue

        iso_ts = _iso(ts) if isinstance(ts, (int, float)) else None

        if method == "cli":
            rec.cli_commits += 1
            cli_total += 1
            rec.cli_users[user] = rec.cli_users.get(user, 0) + 1
            if iso_ts and (rec.last_cli_commit is None or iso_ts > rec.last_cli_commit):
                rec.last_cli_commit = iso_ts
                rec.last_cli_user = user
                # Capture the literal config_diff from the SW_CONFIGURED event.
                # This is already in the event body — Junos `show | compare` output
                # that Mist ingests with every CLI commit. We only store the one
                # for the most recent commit (matches last_cli_commit). Commit
                # comment/log is also captured when present.
                diff = ev.get("config_diff")
                if isinstance(diff, str) and diff.strip():
                    rec.last_cli_diff = diff
                else:
                    rec.last_cli_diff = None  # reset if newer commit lacks diff
                comment = ev.get("commit_comment") or ev.get("commit_log")
                rec.last_cli_comment = (
                    comment.strip() if isinstance(comment, str) and comment.strip()
                    else None
                )
        elif method == "netconf":
            rec.netconf_commits += 1
            nc_total += 1
            if iso_ts and (rec.last_netconf_commit is None or iso_ts > rec.last_netconf_commit):
                rec.last_netconf_commit = iso_ts
        # Other methods (e.g. missing field on older firmware) intentionally ignored.

    if unknown_macs:
        logger.info("  %d events for switches not in cloud-managed inventory "
                    "(unmanaged or decommissioned — ignored)", len(unknown_macs))

    # ------------------------------------------------------------------
    # Verification pass: for every switch that showed CLI drift, confirm
    # it's actually cloud-managed by fetching the site-scoped device record
    # (which returns `mist_configured`). Switches with mist_configured=false
    # cannot drift by definition and must be removed from both numerator
    # AND denominator so the drift ratio reflects only managed devices.
    # ------------------------------------------------------------------
    drift_candidates = [s for s in by_mac.values() if s.has_drift]
    verified_unmanaged: set[str] = set()
    verification_errors = 0

    if drift_candidates:
        logger.info("  verifying mist_configured on %d drift candidate(s)...",
                    len(drift_candidates))
        for sw in drift_candidates:
            if not sw.site_id:
                # Can't verify without site_id — leave in tally, flag in log
                logger.warning("    %s (%s): no site_id, skipping verification",
                               sw.name or sw.mac, sw.mac)
                continue
            try:
                dev = client.get_site_device(sw.site_id, sw.mac)
                if dev.get("mist_configured") is False:
                    verified_unmanaged.add(sw.mac)
                    logger.info("    %s (%s): mist_configured=false → excluded",
                                sw.name or sw.mac, sw.mac)
            except Exception as e:
                verification_errors += 1
                logger.warning("    %s (%s): verification failed (%s) — keeping in tally",
                               sw.name or sw.mac, sw.mac, e)

    if verified_unmanaged:
        logger.info("  excluded %d unmanaged switch(es) from drift tally",
                    len(verified_unmanaged))

    # Rebuild the managed-switch list, dropping verified-unmanaged entries
    # from both the list and the event totals.
    managed_by_mac = {
        mac: sw for mac, sw in by_mac.items() if mac not in verified_unmanaged
    }
    # Recompute commit totals after exclusion
    cli_total = sum(s.cli_commits for s in managed_by_mac.values())
    nc_total = sum(s.netconf_commits for s in managed_by_mac.values())

    switches_list = sorted(
        managed_by_mac.values(),
        key=lambda s: (s.cli_commits, s.drift_ratio),
        reverse=True,
    )
    with_drift = sum(1 for s in switches_list if s.has_drift)

    # Phase 3: correlate drift events with Wired SLE data
    if with_drift > 0 and sle_correlation_enabled:
        correlate_drift_with_sle(client, org_id, switches_list)
        impacted = sum(1 for s in switches_list if s.has_sle_impact)
        if impacted:
            logger.info("  %d switch(es) show SLE-correlated operational impact",
                        impacted)

    report = OrgDriftReport(
        org_id=org_id,
        org_name=org_name,
        cloud=cloud,
        window_days=window_days,
        window_start=start_dt.isoformat(),
        window_end=now.isoformat(),
        total_switches=len(switches_list),
        switches_with_drift=with_drift,
        total_cli_commits=cli_total,
        total_netconf_commits=nc_total,
        switches=switches_list,
    )
    logger.info("  drift: %d/%d switches (%.1f%%) — severity=%s",
                with_drift, len(switches_list), report.drift_ratio * 100, report.severity)
    return report


# ---------------------------------------------------------------------------
# Output: JSON
# ---------------------------------------------------------------------------

def write_json(reports: list[OrgDriftReport], path: Path) -> None:
    payload = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "tool": "drift_detector.py",
        "version": "1.0",
        "orgs": [r.to_dict() for r in reports],
    }
    path.write_text(json.dumps(payload, indent=2))
    logger.info("Wrote JSON report to %s", path)


# ---------------------------------------------------------------------------
# Output: HTML
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Mist Config Drift Report</title>
<style>
  :root {{
    --bg: #0f1419; --panel: #1a1f2e; --fg: #e6e9ef; --muted: #8a94a6;
    --accent: #4aa3ff; --healthy: #34c759; --watch: #ffcc00; --risk: #ff3b30;
    --border: #2a3142;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--fg); line-height: 1.5;
  }}
  header {{
    padding: 24px 32px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: baseline;
  }}
  header h1 {{ margin: 0; font-size: 22px; font-weight: 600; }}
  header .meta {{ color: var(--muted); font-size: 13px; }}
  main {{ padding: 24px 32px; max-width: 1400px; margin: 0 auto; }}
  .org {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    margin-bottom: 24px; overflow: hidden;
  }}
  .org-head {{
    padding: 16px 20px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
  }}
  .org-head h2 {{ margin: 0; font-size: 17px; font-weight: 600; }}
  .org-head .sub {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
  .badge {{
    padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.5px;
  }}
  .badge.healthy  {{ background: rgba(52,199,89,0.15); color: var(--healthy); }}
  .badge.watch    {{ background: rgba(255,204,0,0.15); color: var(--watch); }}
  .badge.at_risk  {{ background: rgba(255,59,48,0.15); color: var(--risk); }}
  .badge.critical {{ background: rgba(255,59,48,0.3); color: #fff;
                     border: 1px solid var(--risk); }}
  .stats {{
    display: grid; grid-template-columns: repeat(6, 1fr); gap: 0;
    border-bottom: 1px solid var(--border);
  }}
  .stat {{ padding: 14px 20px; border-right: 1px solid var(--border); }}
  .stat:last-child {{ border-right: none; }}
  .stat .label {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
  .stat .value {{ font-size: 20px; font-weight: 600; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 20px; text-align: left; border-bottom: 1px solid var(--border); }}
  th {{
    color: var(--muted); font-weight: 500; text-transform: uppercase;
    font-size: 11px; letter-spacing: 0.5px; background: rgba(255,255,255,0.02);
  }}
  tr:last-child td {{ border-bottom: none; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .drift-high {{ color: var(--risk); font-weight: 600; }}
  .drift-mid  {{ color: var(--watch); font-weight: 600; }}
  .empty {{ padding: 24px 20px; color: var(--muted); font-style: italic; text-align: center; }}
  .impact-section {{
    border-top: 1px solid var(--border); background: rgba(255,59,48,0.04);
  }}
  .impact-section h3 {{
    margin: 0; padding: 14px 20px 10px; font-size: 13px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.5px; color: var(--risk);
  }}
  .impact-section .sub {{ padding: 0 20px 12px; color: var(--muted); font-size: 12px; }}
  .metric-pill {{
    display: inline-block; padding: 2px 8px; margin-right: 6px; border-radius: 4px;
    font-size: 11px; font-variant-numeric: tabular-nums;
  }}
  .metric-pill.correlated {{ background: rgba(255,59,48,0.2); color: var(--risk); font-weight: 600; }}
  .metric-pill.no_impact  {{ background: rgba(52,199,89,0.12); color: var(--healthy); }}
  .metric-pill.insufficient_data {{ background: rgba(138,148,166,0.15); color: var(--muted); }}
  .metric-pill.error {{ background: rgba(255,204,0,0.15); color: var(--watch); }}
  .conf-tag {{
    display: inline-block; padding: 1px 5px; margin-right: 5px; border-radius: 3px;
    font-size: 10px; font-weight: 700; letter-spacing: 0.5px; vertical-align: middle;
  }}
  .conf-tag.conf-high {{ background: var(--risk); color: #fff; }}
  .conf-tag.conf-low  {{ background: rgba(255,204,0,0.35); color: #000; }}
  .row-high-conf td {{ background: rgba(255,59,48,0.06); }}
  .row-low-conf td  {{ background: rgba(255,204,0,0.03); }}
  .diff-row td {{ padding: 0; background: rgba(0,0,0,0.15); }}
  .diff-details {{ padding: 0; }}
  .diff-details summary {{
    padding: 8px 20px; cursor: pointer; color: var(--muted); font-size: 12px;
    user-select: none;
  }}
  .diff-details summary:hover {{ color: var(--text); background: rgba(255,255,255,0.03); }}
  .diff-details[open] summary {{ color: var(--text); border-bottom: 1px solid var(--border); }}
  .diff-comment {{
    padding: 8px 20px; font-size: 12px; color: var(--muted); font-style: italic;
    border-bottom: 1px solid var(--border);
  }}
  .diff-block {{
    margin: 0; padding: 12px 20px; font-family: "SF Mono", Menlo, Consolas, monospace;
    font-size: 11.5px; line-height: 1.55; white-space: pre-wrap;
    overflow-wrap: break-word; color: var(--muted);
  }}
  .diff-block .d-add {{ color: #5bd97a; background: rgba(91,217,122,0.12); display: block; }}
  .diff-block .d-rem {{ color: #ff6a5a; background: rgba(255,106,90,0.12); display: block; }}
  .diff-block .d-hdr {{ color: var(--text); font-weight: 500; display: block; margin-top: 4px; }}
  footer {{ padding: 20px 32px; color: var(--muted); font-size: 12px; text-align: center; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Mist Config Drift Report</h1>
    <div class="meta">Window: last {window_days} days · Generated {generated_at}</div>
  </div>
  <div class="meta">{org_count} org(s) analyzed</div>
</header>
<main>
{org_sections}
</main>
<footer>
  drift_detector.py · Local execution · No customer data leaves environment
</footer>
</body>
</html>
"""

ORG_SECTION = """<section class="org">
  <div class="org-head">
    <div>
      <h2>{org_name}</h2>
      <div class="sub">{cloud} · {org_id}</div>
    </div>
    <span class="badge {severity}">{severity_label}</span>
  </div>
  <div class="stats">
    <div class="stat"><div class="label">Switches</div><div class="value">{total_switches}</div></div>
    <div class="stat"><div class="label">With Drift</div><div class="value">{switches_with_drift}</div></div>
    <div class="stat"><div class="label">SLE Impact (H / L)</div><div class="value">{switches_with_high_confidence_sle_impact} / {low_conf_only}</div></div>
    <div class="stat"><div class="label">Drift Ratio</div><div class="value">{drift_pct:.1f}%</div></div>
    <div class="stat"><div class="label">CLI Commits</div><div class="value">{total_cli_commits}</div></div>
    <div class="stat"><div class="label">NETCONF Commits</div><div class="value">{total_netconf_commits}</div></div>
  </div>
  {table}
  {impact_section}
</section>"""

EMPTY_TABLE = '<div class="empty">No drift detected in this window.</div>'


def _row_class(ratio: float) -> str:
    if ratio >= 0.5:
        return "drift-high"
    if ratio > 0:
        return "drift-mid"
    return ""


def _format_config_diff(diff_text: str) -> str:
    """
    Format a Junos `show | compare` diff blob as color-coded HTML.

    Rules (matches Junos output):
      - Lines starting with '+' are additions (green)
      - Lines starting with '-' are removals (red)
      - Lines starting with '[edit ...]' are context headers (neutral, bold)
      - Everything else is unchanged context (muted)

    All text is HTML-escaped before wrapping in spans, so a malicious diff
    containing e.g. '<script>' in a comment can't break out of the <pre>.
    """
    lines = diff_text.splitlines()
    out_parts: list[str] = []
    for line in lines:
        escaped = html_lib.escape(line)
        stripped = line.lstrip()
        if stripped.startswith("+"):
            out_parts.append(f'<span class="d-add">{escaped}</span>')
        elif stripped.startswith("-"):
            out_parts.append(f'<span class="d-rem">{escaped}</span>')
        elif stripped.startswith("[edit"):
            out_parts.append(f'<span class="d-hdr">{escaped}</span>')
        else:
            out_parts.append(escaped)
    return "\n".join(out_parts)


def _render_org_section(r: OrgDriftReport) -> str:
    drifted = [s for s in r.switches if s.has_drift]
    if drifted:
        rows = []
        for sw in drifted[:50]:  # cap for readability; full data in JSON
            cls = _row_class(sw.drift_ratio)
            # Format top CLI users: "mist(3), root(1)"
            top_users = sorted(sw.cli_users.items(), key=lambda x: x[1], reverse=True)
            users_str = ", ".join(f"{u}({c})" for u, c in top_users[:3]) or "—"
            rows.append(
                "<tr>"
                f"<td>{sw.name or '(unnamed)'}</td>"
                f"<td>{sw.site_name}</td>"
                f"<td>{sw.model}</td>"
                f"<td>{sw.mac}</td>"
                f'<td class="num {cls}">{sw.cli_commits}</td>'
                f'<td class="num">{sw.netconf_commits}</td>'
                f'<td class="num {cls}">{sw.drift_ratio * 100:.0f}%</td>'
                f"<td>{sw.last_cli_user or '—'}</td>"
                f"<td>{users_str}</td>"
                f"<td>{sw.last_cli_commit or '—'}</td>"
                "</tr>"
            )
        table = (
            "<table><thead><tr>"
            "<th>Switch</th><th>Site</th><th>Model</th><th>MAC</th>"
            "<th>CLI</th><th>NETCONF</th><th>Drift %</th>"
            "<th>Last CLI User</th><th>CLI Users (count)</th><th>Last CLI Commit</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
        if len(drifted) > 50:
            table += f'<div class="empty">…and {len(drifted) - 50} more. See JSON for full list.</div>'
    else:
        table = EMPTY_TABLE

    # Build the Impact Analysis section — shows only switches with SLE-correlated degradation.
    # High-confidence impacted switches are listed first so a reviewer focuses there.
    impacted = sorted(
        [s for s in r.switches if s.has_sle_impact],
        key=lambda s: (not s.has_high_confidence_sle_impact, s.name or s.mac),
    )
    if impacted:
        impact_rows = []
        for sw in impacted:
            # One pill per metric, colored by correlation status; correlated pills
            # carry a "HIGH" or "LOW" confidence tag.
            pills = []
            for c in sw.sle_correlations:
                if c.status == "correlated":
                    conf_tag = ('<span class="conf-tag conf-high">HIGH</span>'
                                if c.confidence == "high"
                                else '<span class="conf-tag conf-low">LOW</span>')
                    label_body = f"{c.metric}: {c.trigger_reason or 'triggered'}"
                    if c.top_classifier:
                        label_body += f" ({c.top_classifier})"
                    pill_html = (f'<span class="metric-pill correlated">'
                                 f'{conf_tag}{label_body}</span>')
                    pills.append(pill_html)
                    continue
                if c.status == "no_impact":
                    parts: list[str] = []
                    if c.value_delta is not None and c.y_label:
                        parts.append(f"{c.value_delta:+.2f} {c.y_label}")
                    elif c.value_delta is not None:
                        parts.append(f"{c.value_delta:+.3f}")
                    if c.degraded_delta_seconds:
                        parts.append(f"{c.degraded_delta_seconds:+.0f}s degraded")
                    label = f"{c.metric}: " + (", ".join(parts) if parts else "stable")
                elif c.status == "insufficient_data":
                    label = f"{c.metric}: n/a"
                else:
                    label = f"{c.metric}: error"
                pills.append(f'<span class="metric-pill {c.status}">{label}</span>')

            row_class = ("row-high-conf" if sw.has_high_confidence_sle_impact
                         else "row-low-conf")
            impact_rows.append(
                f'<tr class="{row_class}">'
                f"<td>{html_lib.escape(sw.name or '(unnamed)')}</td>"
                f"<td>{html_lib.escape(sw.site_name or '')}</td>"
                f"<td>{html_lib.escape(sw.last_cli_commit or '—')}</td>"
                f"<td>{html_lib.escape(sw.last_cli_user or '—')}</td>"
                f"<td>{''.join(pills)}</td>"
                "</tr>"
            )
            # Diff row: only if we actually captured a config_diff for the
            # most-recent CLI commit. The SW_CONFIGURED event's config_diff
            # field is Junos `show | compare` output. Rendered collapsed by
            # default — expand on click.
            if sw.last_cli_diff:
                diff_html = _format_config_diff(sw.last_cli_diff)
                comment_html = ""
                if sw.last_cli_comment:
                    comment_html = (
                        f'<div class="diff-comment">Commit comment: '
                        f'{html_lib.escape(sw.last_cli_comment)}</div>'
                    )
                impact_rows.append(
                    f'<tr class="diff-row {row_class}"><td colspan="5" class="diff-details">'
                    f'<details>'
                    f'<summary>View config diff ({sw.last_cli_diff.count(chr(10))} '
                    f'lines, Junos show | compare)</summary>'
                    f'{comment_html}'
                    f'<pre class="diff-block">{diff_html}</pre>'
                    f'</details>'
                    f'</td></tr>'
                )
        impact_section = (
            '<div class="impact-section">'
            '<h3>⚠ Impact Analysis — Drift Correlated With SLE Degradation</h3>'
            '<div class="sub">Hybrid signal: classifier activity delta (primary, '
            f'post − pre ≥ {SLE_CLASSIFIER_ACTIVITY_DELTA_THRESHOLD}) gates a '
            'per-metric value comparison (secondary). <strong>HIGH</strong> '
            'confidence = both signals fired. <strong>LOW</strong> confidence '
            '= classifier activity only — review the config diff before acting.'
            '</div>'
            '<table><thead><tr>'
            '<th>Switch</th><th>Site</th><th>Commit Time</th><th>User</th><th>SLE Deltas</th>'
            '</tr></thead><tbody>'
            + "".join(impact_rows)
            + '</tbody></table></div>'
        )
    else:
        impact_section = ""

    severity_label = {
        "healthy": "Healthy", "watch": "Watch",
        "at_risk": "At Risk", "critical": "Critical",
    }[r.severity]
    low_conf_only = r.switches_with_sle_impact - r.switches_with_high_confidence_sle_impact
    return ORG_SECTION.format(
        org_name=r.org_name,
        cloud=r.cloud,
        org_id=r.org_id,
        severity=r.severity,
        severity_label=severity_label,
        total_switches=r.total_switches,
        switches_with_drift=r.switches_with_drift,
        switches_with_high_confidence_sle_impact=r.switches_with_high_confidence_sle_impact,
        low_conf_only=low_conf_only,
        drift_pct=r.drift_ratio * 100,
        total_cli_commits=r.total_cli_commits,
        total_netconf_commits=r.total_netconf_commits,
        table=table,
        impact_section=impact_section,
    )


def write_html(reports: list[OrgDriftReport], path: Path, window_days: int) -> None:
    sections = "\n".join(_render_org_section(r) for r in reports) or \
               '<div class="empty">No orgs analyzed.</div>'
    html = HTML_TEMPLATE.format(
        window_days=window_days,
        generated_at=datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        org_count=len(reports),
        org_sections=sections,
    )
    path.write_text(html)
    logger.info("Wrote HTML report to %s", path)


# ---------------------------------------------------------------------------
# Org registry loading
# ---------------------------------------------------------------------------

def load_orgs_file(path: Path) -> list[dict]:
    """
    Expected orgs.json format (matches existing tooling):
      {
        "orgs": [
          {"name": "...", "org_id": "...", "cloud": "global01", "token": "..."}
        ],
        "global_token": "..."    # optional fallback
      }
    """
    data = json.loads(path.read_text())
    orgs = data.get("orgs", [])
    global_token = data.get("global_token") or os.environ.get("MIST_TOKEN")
    for o in orgs:
        if not o.get("token"):
            o["token"] = global_token
    return orgs


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Detect config drift (CLI vs NETCONF commits) across Mist orgs. "
                    "Auto-loads orgs.json from the script directory.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--org-id",
                   help="Analyze a single org by ID. Omit to analyze all orgs in orgs.json.")
    p.add_argument("--days", type=int, default=DEFAULT_WINDOW_DAYS,
                   help="Rolling window in days")
    p.add_argument("--out-json", type=Path, default=Path("drift_report.json"))
    p.add_argument("--out-html", type=Path, default=Path("drift_report.html"))
    p.add_argument("--no-sle-correlation", action="store_true",
                   help="Skip Phase 3 SLE correlation (faster; drift-only output)")
    p.add_argument("--dump-first-event", action="store_true",
                   help="Print the raw JSON of the first SW_CONFIGURED event per org "
                        "and exit (for validating payload shape)")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    # Auto-load orgs.json from the script directory (same pattern as audit.py)
    orgs_path = Path(__file__).parent / "orgs.json"
    if not orgs_path.exists():
        logger.error("orgs.json not found at %s", orgs_path)
        return 2

    try:
        all_orgs = load_orgs_file(orgs_path)
    except Exception as e:
        logger.error("Failed to parse %s: %s", orgs_path, e)
        return 2

    # Filter to a single org if --org-id specified
    if args.org_id:
        all_orgs = [o for o in all_orgs if o.get("org_id") == args.org_id]
        if not all_orgs:
            logger.error("Org ID %s not found in orgs.json", args.org_id)
            return 2

    targets: list[tuple[str, str, str]] = []  # (org_id, cloud, token)
    for o in all_orgs:
        if o.get("org_id") and o.get("cloud") and o.get("token"):
            targets.append((o["org_id"], o["cloud"], o["token"]))
        else:
            logger.warning("Skipping incomplete org entry: %s", o.get("name", "?"))

    if not targets:
        logger.error("No valid orgs to analyze.")
        return 2

    reports: list[OrgDriftReport] = []
    for org_id, cloud, token in targets:
        base = CLOUD_BASES.get(cloud)
        if not base:
            logger.error("Unknown cloud '%s' — skipping %s", cloud, org_id)
            continue
        client = MistClient(base, token)

        if args.dump_first_event:
            print(f"\n=== {cloud} / {org_id} ===")
            duration = f"{args.days}d"
            try:
                first = next(
                    iter(client.search_sw_configured_events(org_id, duration)),
                    None,
                )
            except Exception as e:
                print(f"  ERROR: {e}")
                continue
            if first is None:
                print(f"  (no SW_CONFIGURED events in last {duration})")
            else:
                print(json.dumps(first, indent=2, default=str))
            continue

        try:
            reports.append(analyze_org(
                client, org_id, cloud,
                window_days=args.days,
                sle_correlation_enabled=not args.no_sle_correlation,
            ))
        except Exception as e:
            logger.error("Failed to analyze %s on %s: %s", org_id, cloud, e)

    if args.dump_first_event:
        return 0

    if not reports:
        logger.error("No reports generated.")
        return 1

    write_json(reports, args.out_json)
    write_html(reports, args.out_html, window_days=args.days)

    # Console summary
    print("\n=== Drift Detection Summary ===")
    for r in reports:
        impact_note = ""
        hi = r.switches_with_high_confidence_sle_impact
        lo = r.switches_with_sle_impact - hi
        if hi or lo:
            impact_note = f" [SLE: {hi} high, {lo} low]"
        print(f"  {r.org_name:30s} {r.cloud:10s} "
              f"{r.switches_with_drift:4d}/{r.total_switches:4d} drifted "
              f"({r.drift_ratio * 100:5.1f}%) — {r.severity}{impact_note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
