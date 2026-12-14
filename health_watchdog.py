#!/usr/bin/env python3
"""
Customer Health Watchdog
5-Signal Wired-Focused Health Scoring for Juniper Mist Wired Assurance

Scores customer orgs across 5 signal dimensions (wireless inputs removed):
  1. Wired SLEs          — 20% weight  (4 metrics: switch-health-v2, throughput,
                                        stc-v4, bandwidth-v2 from sites-sle)
  2. Device Events       — 50% weight  (severity-weighted counts from 44 tracked
                                        switch event types; see EVENT_SEVERITY)
  3. Marvis Actions      — 10% weight  (filtered to "switch" + "layer_1" only)
  4. Best Practice Audit — 10% weight  (BPDU, storm, protect-RE, vMAC, firmware)
  5. Config Drift        — 10% weight  (CLI vs NETCONF commits via drift_detector)

Rearchitected from the prior 7-signal wireless+wired hybrid. Removed signals:
alerts (double-counted events), stability (absorbed into events with severity
weighting), config hygiene (overlapped with drift).

Algorithm:
  Phase 1 (Discovery): For each org, fetch org stats, wired SLE, Marvis Actions,
    switch event counts, network templates, inventory, and drift data.
  Phase 2 (Estimate): Show total API calls, ask for confirmation.
  Phase 3 (Score): Compute 5 signals and composite score per org.
  Phase 4 (Output): Write interactive HTML report + Excel workbook.

Signal 2 (Events) uses a hybrid two-pass design that bounds API cost while
keeping role-aware precision where it matters:
  Pass 1 (high-volume penalty): the cheap /devices/events/count call returns
    {event_type: count}. Event types with count >= HIGH_VOLUME_THRESHOLD
    (1000) get a flat per-type penalty (-10 sev 4/5, -5 sev 2/3, 0 sev 1).
    No per-event detail is fetched for these — when a single event type
    fires that many times we just say "this is bad" and move on.
  Pass 2 (low-volume curve with role weighting): event types with count <
    HIGH_VOLUME_THRESHOLD are fetched in a single paginated /search call
    using comma-separated `type=A,B,C` filter. Each event's `model` field
    drives a per-event role multiplier (1.5× for core/dist/border-leaf
    models matching ROLE_CORE_DIST_PATTERN). Result feeds the existing
    severity-weighted log curve.

Final score: max(0, min(100, curve_score - high_volume_penalty)).

Severity-weighted log scoring — events outside EVENT_SEVERITY contribute 0.
This prevents new event types from inflating scores without deliberate review.

Signal 5 (Config Drift) is provided by the companion drift_detector module.
Correlated findings (drift with SLE impact) render inline as expandable
cards with the literal Junos config_diff.

Supports delta tracking: stores previous run data in a JSON file and shows
24-hour trend in reports.

Usage:
  pip install requests
  python3 health_watchdog.py
"""

import sys
import os
import time
import json
import math
import re
import getpass
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse, parse_qs

try:
    import requests
except ImportError:
    print("Missing dependency: requests\n  pip install requests")
    sys.exit(1)

# Signal 7: Config drift detection (imported from companion module)
try:
    from drift_detector import (
        analyze_org as drift_analyze_org,
        MistClient as DriftMistClient,
        _format_config_diff as drift_format_diff,
    )
    DRIFT_AVAILABLE = True
except ImportError:
    DRIFT_AVAILABLE = False
    print("Warning: drift_detector.py not found — drift signal will use neutral score (75)")
    # Fallback: if drift_detector isn't importable, we'll never show diffs
    # anyway (drift_summary stays None), but define a stub so HTML builder
    # references don't break.
    def drift_format_diff(text):
        import html as _html
        return _html.escape(text or "")


CLOUD_URLS = {
    "1":  "https://api.mist.com",
    "2":  "https://api.gc1.mist.com",
    "3":  "https://api.gc2.mist.com",
    "4":  "https://api.gc3.mist.com",
    "5":  "https://api.gc4.mist.com",
    "6":  "https://api.gc5.mist.com",
    "7":  "https://api.gc6.mist.com",
    "8":  "https://api.gc7.mist.com",
    "9":  "https://api.ac2.mist.com",
    "10": "https://api.ac5.mist.com",
    "11": "https://api.ac6.mist.com",
    "12": "https://api.eu.mist.com",
}

# HPE logo as inline base64 data URI — keeps the dashboard a single-file artifact
# without external image dependencies. Source: HPE-logo-full-clr-pos-rgb.png,
# resized to 196x56 for header use.
HPE_LOGO_DATA_URI = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAMQAAAA4CAYAAACi9lcJAAAGBklEQVR42u2dS4gcRRjHf9U9s8mOYtiFhaCrZFF8oJhcfCA+WAgeTMCIRuNFCIggePEkniaDoqCgBxF83ATBjSyur2PYg4KEkEXwQUQlItGEGLNg4mbjTHd7qCqmGHcz1ev09GO+PxTD7M50V39V/+9ZVQOQeLTYvN6BRki+qJnXZ0y/2pfoe2Rej5rvKM97BOb1pjXkkHdbBU4D3wKfAS8DDwHTPc8QOs/xf2GvMwP8UzB5DKzVEJQRm4Ap024Gdpm/LxvifwwsACccYtjJK/BgvaB8sBo6dqzgBLATeAP4DngbuNH5v4y3EKKyUGb8AmMBlOMidoArgKeMxXgJGDfkCUV0QohRIkloYqzEEKMBPA98BewwhBFXWQgxkuRwibEd+ALYbd4LKYQQI02MCLjcBNsPGlKI+ySEGFnYTFMAzAG3GZLIHHAgZnPwsBmdrLW+29IowAidtj1oYopzTkBeVnkIIQquiYdNwDT3DY27tA14FZ2JCp3rlF0eQogCIQbmM9S6AXAZuiA3DVwDjPXcP/Ac9wh4EngLWMqQFAvA2Yyt0EAhSzcuHV/5LN2InX5MDkkGdeBa4Angc6cvHc8xtTL7yHNMN7p0Y5tYiNHGJPCXmUBxhgqsDfxs2nvA3cBrTrDcb4KH5jq7gOuAnzLq8wR6CUlW8hBClCCo7gxhAvQG1V8C9wDvAw97kEKZftaBR9HVbN8+x451UAWRx8B8UkE5YV2WiG71+SKwDzjiGRPYyby7J0Dv951NdJeMBB5NXCbB0GGrzx3gaeCwh/a2k3U7sBU45RH8rppr+86dv4UQgjxJEZoEwiHg/j6ukzJWpoFeRn6Kbq1iLTcJ4Hfgzg30LS6DAMVlqh5sXDHvuFY+E/WGHjfKN37p10oFsRDVgw12l8x73xT51d53aDb9J/qBA6UMzqQOsb71TFuHmMnZ+trnuxJYoX+9wMruHVGS6R/eZhbyJoTNoYvLtz5WTBv3/HzD61MH94awY1IIoXGObpovT0TOoAuGgWYzoNWKCW6dVlHnKCqoQ5KQlC9OGAQh7EO/id7Inve6FHv/mYK4cEVEw1vrp1EuMQEJk4SBIkmoFh3SW4h7C5xZEXTd2gi4yrhLiad8zqS4R5soqgMJSaJGmRBRAYkgccR/ZaKA250x8xnnX1PcQaGUsRBqpAkhrknxYbNHj3laT6tQfnC+P9LmVVAd1I1F2Ile6Nfv2BmbqTuPPscJSlJRFkII+rlJdXRNYQpdU/DR9LY+8TX6aMxg1C2EVKqz8+GzXLrgXt8WH9vA9ei90jP47Z6zAfcnjoKMhRCCQaLtTNIs4wQXW4H9wHPAlhRkCNGrV+cyc5eSJAJV2UMGivZgRcxwTKILmFloW4XeQ70FnVa9BbgPmKW7ddV3X7XNPs2jM0zZ7KlubA4JyuOZ1yowAYtEzBqwmLHbMYY+aCBYY4L7bsixrlIbeJGsCq0KuLC6QMJZFIqk+PFJWkJcNINdBGIkpv/1gsl0Ykj3iZ2xsGvMfGGtwyvAscysg1IkUfQsj7d+qZqFsBplL3pZcY18i3Q1o932Ay9QrLNKh6UFN7o908pqCWjRPdEvI2mEEyw2T/AHAVPVO2TgN9OKgjMFlGmR3UprGU4DjxiLn3GqNYqYbXVImgGqVTlCjDnmOW8L0Smgu1RkWMvwJ/AAcLwA41h6QiSO35on291jUAT9ZWXjrR/RR9R8I2RY3w8VVJcIkWPR54C7hAxCiFGB+3NaiUOE79EHke0zMVcgZBicyyTwC1yHRQBXsfWmXg8D76JP8lt1gudYhkgIMUzktUT+PPp3qw8BnxpCuH0SqyCEyMVtOQJcILv0a2yuv4w+NOw4urh2zLzvJWcsZBBC5EEEZSbeHuBkTv2wv0Jq4wkhghAidzQcnz7OcOKrHkLa+KBTMA8yZLFZ40MCFptyHP4IInaIIAGsipaZbXXK0l0hhCBDRzJBBcHrfNCq7GpXgSBdZDW+eU+V90MIBOmwslrpHXMCQcoYQpXq6CJZuiEQCCEEAiGEQCCEEAiEEAKBEEIgEEIIBAPFv7tiRB+5eKm6AAAAAElFTkSuQmCC'


# Short-name → base URL map for orgs.json cloud field.
# Mirrors drift_detector.CLOUD_BASES (authoritative source) but strips the
# trailing "/api/v1" path since the watchdog adds that at the call site.
# Kept in sync with drift_detector.py; if you change one, change the other.
# NOTE: global02–global05, eu02, apac02, awseast entries have NOT been
# validated against real orgs in production — treat first-run results as
# URL-validation exercises.
# ── Mist cloud registry ────────────────────────────────────────────
#
# Canonical record per cloud: three URLs that together describe how to
# talk to that cloud:
#
#   - base_url        : external API endpoint (always HTTPS, auth required)
#   - internal_url    : internal events search endpoint (no auth, internal
#                       network only). Used when -i / --internal is set.
#   - internal_vc_url : internal per-VC kafka-state endpoint (no auth,
#                       internal network only). Different host pattern from
#                       internal_url: the `internal-` segment is dropped.
#                       Used when -i is set, replaces N per-VC public-API
#                       calls with N internal calls (no rate limit).
#
# The CANONICAL key is what we round-trip into result dicts (so dashboards
# and saved JSON show a stable name across runs). Aliases let users type
# the names they actually use day-to-day ("eu", "uk", "uae", etc.) and
# get the same cloud back.
#
# Authoritative source: provided directly by Juniper Mist internal team.
# Adding a new cloud: add a CLOUDS entry + (optional) alias. Resolution is
# automatic from there (no other code needs to change).
CLOUDS = {
    "global01": {
        "base_url":         "https://api.mist.com",
    },
    "gc1": {
        "base_url":         "https://api.gc1.mist.com",
    },
    "ac2": {
        "base_url":         "https://api.ac2.mist.com",
    },
    "gc2": {
        "base_url":         "https://api.gc2.mist.com",
    },
    "gc4": {
        "base_url":         "https://api.gc4.mist.com",
    },
    "eu01": {
        "base_url":         "https://api.eu.mist.com",
    },
    "uk": {
        "base_url":         "https://api.gc3.mist.com",
    },
    "uae": {
        "base_url":         "https://api.ac6.mist.com",
    },
    "apac01": {
        "base_url":         "https://api.ac5.mist.com",
    },
    "apac02": {
        "base_url":         "https://api.gc5.mist.com",
    },
    "apac03": {
        "base_url":         "https://api.gc7.mist.com",
    },
}

# Aliases let users type the name they know. Both sides of every alias are
# accepted in --cloud, in orgs.json `cloud` fields, and from plain-text mode.
# Keys are the user-facing name; values are the canonical CLOUDS key.
CLOUD_ALIASES = {
    "eu":      "eu01",   # operators say "EU" but the canonical name is eu01
    "gc3":     "uk",     # URL-derived name vs operator name
    "ac6":     "uae",
    "ac5":     "apac01",
    "gc5":     "apac02",
    "gc7":     "apac03",
}

# Back-compat shim — older code paths reference CLOUD_NAME_TO_URL. The new
# CLOUDS dict-of-dicts is the source of truth; this projection is kept so
# we don't have to chase every call site at once.
CLOUD_NAME_TO_URL = {name: cfg["base_url"] for name, cfg in CLOUDS.items()}


def resolve_cloud(value: str) -> str:
    """
    Normalize a cloud reference to a full base URL.

    Accepts:
      - Canonical short name (e.g. "global01", "eu01", "uk")
      - Alias (e.g. "eu" → eu01, "gc3" → uk, "ac5" → apac01)
      - Full URL (e.g. "https://api.mist.com") → returned unchanged
      - Bare hostname (e.g. "api.mist.com") → prefixed with https://
    Raises ValueError for unrecognized short names.
    """
    if not value:
        raise ValueError("cloud field is required")
    # Case-insensitive matching: operators write "EU" and "eu" interchangeably
    key = value.lower() if isinstance(value, str) else value
    # Alias → canonical → base_url
    canonical = CLOUD_ALIASES.get(key, key)
    if canonical in CLOUDS:
        return CLOUDS[canonical]["base_url"]
    if isinstance(value, str) and value.startswith("http"):
        return value
    if isinstance(value, str) and "." in value:  # looks like a bare hostname
        return f"https://{value}"
    valid = sorted(set(list(CLOUDS) + list(CLOUD_ALIASES)))
    raise ValueError(
        f"unrecognized cloud '{value}' — expected one of "
        f"{valid} or a full URL"
    )


def cloud_short_name(base_url: str) -> str:
    """
    Reverse lookup: a full base URL → its canonical short name
    (e.g. "global01"). Falls back to the hostname if the URL isn't a known
    cloud — keeps the label readable in the dashboard column. Used at
    result-dict assembly time so each org carries a stable, human-friendly
    cloud label.
    """
    for short, cfg in CLOUDS.items():
        if cfg["base_url"] == base_url:
            return short
    # Unknown — extract the host as a fallback so the column isn't blank
    try:
        from urllib.parse import urlparse
        host = urlparse(base_url).hostname or base_url
        return host
    except Exception:
        return base_url


def cloud_internal_events_url(base_url: str) -> str:
    """
    Look up the internal events URL for a given external base URL.
    Returns None if the cloud isn't in our table (caller should fall back
    to the public-API events path).
    """
    for cfg in CLOUDS.values():
        if cfg["base_url"] == base_url:
            return cfg["internal_url"]
    return None


def cloud_internal_vc_url(base_url: str, vc_mac: str) -> str:
    """
    Look up the internal VC URL for a given external base URL, formatted
    with the requested vc_mac. Returns None if the cloud isn't in our
    table (caller should fall back to the public-API per-VC path).

    URL pattern is shared across all clouds — `http://{host}/internal/
    devices/{vc_mac}/kafka`. Only the host varies per-cloud (see
    `internal_vc_host` in CLOUDS).
    """
    for cfg in CLOUDS.values():
        if cfg["base_url"] == base_url:
            host = cfg.get("internal_vc_host")
            if host:
                return f"http://{host}/internal/devices/{vc_mac}/kafka"
    return None

API_LIMIT_PER_HOUR = 5000
SAFE_THRESHOLD = 4500
BASELINE_VERSION = (23, 4, 2, 4)  # 23.4R2-S4
VERSION_RE = re.compile(r"(\d+)\.(\d+)R(\d+)(?:-S(\d+))?")
DATA_FILE = "watchdog_previous_run.json"


# ── Scoring weights ──────────────────────────────────────────────────────────
#
# 5-signal wired-focused composite. Rearchitected from the 7-signal hybrid
# wireless+wired model. Events now dominates (50%) because it's ground truth
# for customer pain — disconnects, EVPN isolations, BGP drops etc. all fire
# here with severity-weighted counts. Previous signals dropped: alerts (double-
# counted events), stability (absorbed into events), config hygiene (overlapped
# with drift). Wireless branches of remaining signals removed.

WEIGHTS = {
    "sle":           0.20,   # wired-only SLE from /insights/sites-sle
    "events":        0.50,   # severity-weighted device events (switches only)
    "marvis":        0.10,   # Marvis Actions filtered to switch + layer_1
    "best_practice": 0.10,   # BPDU/storm/protect-RE/vMAC/firmware compliance
    "drift":         0.10,   # CLI vs NETCONF commits, SLE-correlated
}


# ── Event severity table (wired switch events only) ──────────────────────────
#
# Severity scale: 5 = customer-facing outage, 4 = significant degradation,
# 3 = concerning, 2 = worth tracking, 1 = benign lifecycle.
#
# Events not in this dict contribute ZERO to the score — by design. This
# prevents new event types emitted by Mist from silently inflating scores
# without a deliberate severity assignment. 44 events covered below.
#
# Two scoring modes available — toggle EVENT_SCORE_MODE below.
#   "log"    (DEFAULT): contribution = log10(count + 1) × severity
#                       — dampens chatty event types (a single misbehaving
#                       LACPD spewing 100k events doesn't crater the score
#                       while still ranking it as the worst contributor)
#   "linear":           contribution = count × severity
#                       — kept for A/B comparison; one chatty event type can
#                       drive the entire score to zero
# `score_events` always computes BOTH and the HTML report shows them
# side-by-side so you can compare. Composite score uses the mode chosen here.

EVENT_SCORE_MODE = "log"   # "log" | "linear"

# Per-severity cap on the COUNT used to compute each event's log contribution.
# Beyond this many occurrences of a single event type, additional instances
# add nothing to that type's contribution.
#
# Originally a single value (1000) — but that flattened the difference between
# real outages and chatty events because sev-5 (outage) and sev-4 (degradation)
# both maxed at log10(1001) × severity. With sev 4/5 capped 10× higher, a real
# pile-up of disconnects or BGP downs now scales meaningfully past chatter:
#
#   sev 5 @ 50 events:    log10(51)   × 5 ≈  8.5 pts
#   sev 5 @ 500 events:   log10(501)  × 5 ≈ 13.5 pts  (was capped at 15 before)
#   sev 5 @ 5000 events:  log10(5001) × 5 ≈ 18.5 pts  (was capped at 15 before)
#   sev 5 @ 95000 events: log10(10001)× 5 = 20.0 pts  (NEW cap fires here)
#
# Sev 1-3 (lifecycle/warning) keep the tighter 1000 cap to prevent a single
# chatty type (e.g. SW_LACPD_TIMEOUT at sev 4 — wait, that's sev 4 → 10000)
# from drowning out real signal. Lifecycle events at sev 1 are mostly noise.
#
# This is the Option B fix from the conversation log — keeps the cap concept
# but tiers it by severity so real problems show real impact.
LOG_COUNT_CAP_BY_SEVERITY = {
    1: 1000,    # benign lifecycle (e.g. SW_OSPF_NEIGHBOR_UP)
    2: 1000,    # worth tracking
    3: 1000,    # concerning
    4: 10000,   # significant degradation — give them headroom
    5: 10000,   # customer-facing outage — give them headroom
}
# Backward-compat alias for any code that still references the old constant.
# Treats it as the most generous cap so legacy paths don't accidentally
# under-count a high-severity event type.
LOG_COUNT_CAP = max(LOG_COUNT_CAP_BY_SEVERITY.values())

# ── Role classification (for fleet-mix and per-event scoring) ─────────────────
#
# Classifies a switch as core/distribution/border-leaf if its model matches the
# regex below. Used by two of the three event-scoring methods:
#   - Fleet-mix coefficient (B): org-level uplift = 1 + (core_dist_fraction × 0.5)
#   - Per-event (C):             per-event multiplier of 1.5 when event landed on
#                                 a switch matching the regex
#
# Method A (existing /count) doesn't apply role weighting — it's the baseline.

import re as _re_role
ROLE_CORE_DIST_PATTERN = _re_role.compile(
    r"^(EX4650|QFX5120|QFX5130|QFX5700)", _re_role.IGNORECASE
)
ROLE_MULTIPLIER = 1.5

# Maximum SW_PORT_DOWN events to count per (device, port) pair before
# additional flaps are treated as noise. A chronically-bad port can flap
# thousands of times in a 7-day window; without a cap, that single port
# would dominate the org's events score. The cap retains "this port is
# bad" signal while preventing any single port from drowning out other
# problems in the org. Only applied to SW_PORT_DOWN; other event types
# don't have the same spam pattern.
PORT_FLAP_CAP = 10


def _is_core_dist_model(model: str) -> bool:
    """True when the switch model is core/distribution/border-leaf class."""
    if not model or not isinstance(model, str):
        return False
    return bool(ROLE_CORE_DIST_PATTERN.match(model))


# Severity tier → score weight. Tier values in EVENT_SEVERITY (1..5) are
# kept for human display (the HTML "sev N" badge); the actual scoring
# multiplier comes from this table.
#
# Originally these were linear {1,2,3,4,5} matching the tier number — but
# real data showed sev 5 events contributing only 2.4× a sev 2 event in
# log terms. With log compression on top of a 2.5× linear weight, real
# outages were getting drowned by routine STP topology changes.
#
# Exponential-ish weights restore the intuition that severity tiers
# represent qualitatively different event classes:
#   sev 5 (outage)     30 → 30× sev 1, 10× sev 2
#   sev 4 (degraded)   16 → 16× sev 1, ~5× sev 2
#   sev 3 (concern)     8 → 8×  sev 1, ~3× sev 2
#   sev 2 (track)       3 → 3×  sev 1, baseline-ish
#   sev 1 (lifecycle)   1 → barely contributes
#
# Curve thresholds in _curve_log are retuned to compensate for the larger
# raw_log_points totals these weights produce.
EVENT_SEVERITY_WEIGHT = {1: 1, 2: 3, 3: 8, 4: 16, 5: 30}


def _severity_weight(event_type: str) -> int:
    """Look up the scoring weight for an event type. Returns 0 if unscored."""
    tier = EVENT_SEVERITY.get(event_type)
    if tier is None:
        return 0
    return EVENT_SEVERITY_WEIGHT.get(tier, 0)


EVENT_SEVERITY = {
    # Severity 5 — outages / customer-facing breakage
    "SW_DISCONNECTED":                     5,
    "SW_EVPN_CORE_ISOLATED":               5,
    "SW_EVPN_DUPLICATE_MAC":               5,
    "SW_VC_PORT_DOWN":                     5,
    "SW_RESTARTED":                        5,
    "SW_RADIUS_SERVER_UNRESPONSIVE":       5,
    "SW_BGP_NEIGHBOR_DOWN":                5,
    "SW_OSPF_NEIGHBOR_ADJACENCY_FAILED":   5,
    "SW_OSPF_NEIGHBOR_DOWN":               5,
    "SW_BFD_SESSION_DISCONNECTED":         5,
    "SW_IP_CONFLICT":                      5,
    "SW_LLDP_DUPLICATE_CHASSIS_DETECTED":  5,
    "SW_ROGUE_DHCP_SERVER_DETECTED":       5,
    # Severity 4 — significant degradation, redundancy loss, alarms
    "SW_LACPD_TIMEOUT":                    4,
    "SW_PORT_STORM_CONTROL":               4,
    "SW_DDOS_PROTOCOL_VIOLATION_SET":      4,
    "SW_LACP_RX_STALE":                    4,
    "SW_NON_DHCP_CLIENT_DETECTED":         4,
    "SW_VC_MASTER_CHANGED":                4,
    "SW_UPGRADE_FAILED":                   4,
    "SW_TIME_OUT_OF_SYNC_DETECTED":        4,
    # SW_PORT_DOWN is scored ONLY on core / distribution devices. Access
    # port-down events are too noisy to count (clients unplug all day).
    # The role check happens in fetch_all_events_role_weighted (per-event
    # filter against _is_core_dist_model). On the public count-only path
    # — which can't see device model — SW_PORT_DOWN is filtered out by
    # ROLE_CONDITIONAL_EVENTS to keep behavior consistent.
    "SW_PORT_DOWN":                        4,
    # Severity 3 — concerning but not immediately customer-impacting.
    # In -i mode these are NOT fetched from the internal endpoint; they're
    # counted from the public /count response and applied as a flat -10
    # penalty if the org's total sev3 count exceeds SEV3_PENALTY_THRESHOLD.
    "SW_ALARM_CHASSIS_FAN":                3,
    "SW_ALARM_CHASSIS_HOT":                3,
    "SW_ALARM_CHASSIS_PEM":                3,
    "SW_ALARM_CHASSIS_POE":                3,
    "SW_ALARM_CHASSIS_PSU":                3,
    "SW_ALARM_CHASSIS_PARTITION":          3,
    "SW_ALARM_OPTICS_IFACE_SFP_LOW":       3,
    "SW_CONFIG_FAILED":                    3,
    "SW_CONFIG_REVERTED":                  3,
    "SW_EVPN_BGP_PEER_STATUS_CHANGE":      3,
    "SW_MAC_LEARNING_STOPPED":             3,
    "SW_MAC_LIMIT_EXCEEDED":               3,
    "SW_PORT_BPDU_BLOCKED":                3,
    "SW_VC_MEMBER_RESTARTED":              3,
    # Sev 1 and sev 2 are intentionally excluded — they're either positive
    # lifecycle events (BGP_NEIGHBOR_UP, OSPF_NEIGHBOR_UP, etc.) or
    # high-noise-low-signal events (STP_TOPO_CHANGED, etc.) that don't
    # meaningfully indicate customer health.
}

# Events that score ONLY when the device is core / distribution. On access
# devices, these are skipped entirely (effectively sev 0).
#
# Why: some events are noise on access (clients unplug laptops constantly →
# SW_PORT_DOWN flood) but a real signal on shared upstream infrastructure
# (a core port drops → meaningful chunk of the network is degraded).
#
# Implementation:
#   - Role-aware path (-i): the per-event role check in
#     fetch_all_events_role_weighted skips these events on non-core/dist.
#   - Count-only path (no -i): can't see device model, so these events are
#     filtered out before scoring. Means events_score values may differ
#     between -i and non-i collections — by design, since only -i has the
#     data to apply the role filter correctly.
ROLE_CONDITIONAL_EVENTS = {
    "SW_PORT_DOWN",
}

# Events that count toward the "Worst Sites by Critical Events" per-org
# ranking. All Sev 5 events plus SW_PORT_DOWN (since core/dist port-flap is
# real impact). The ranking is `-i`-only — only the internal endpoint
# returns per-event site_id, which is what makes the per-site bucketing
# possible. Without `-i`, this feature is disabled gracefully.
#
# Sev 4 events other than SW_PORT_DOWN are deliberately excluded — they're
# meaningful at portfolio scale but at the per-site level too noisy to
# distinguish a "bad site" from "a site with normal LACP renegotiation."
WORST_SITE_EVENT_TYPES = (
    {etype for etype, sev in EVENT_SEVERITY.items() if sev == 5}
    | {"SW_PORT_DOWN"}
)

# Display name overrides for event types. The canonical identifier (left)
# is what the API returns and what every internal data structure uses;
# the override (right) is what gets shown to humans in the dashboard. Use
# this for events where the API name is opaque or jargon-heavy. Any event
# NOT in this map falls back to the API identifier as-is.
#
# Apply via format_event_label() everywhere an event type appears in
# user-facing text. Do NOT change keys in EVENT_SEVERITY, EVENT_GUIDANCE,
# or anywhere else that uses these as lookups — the API uses these
# identifiers and the rest of the system must keep them as-is.
EVENT_DISPLAY_NAMES = {
    "SW_NON_DHCP_CLIENT_DETECTED":   "Dynamic ARP Inspection Failed",
    "SW_ROGUE_DHCP_SERVER_DETECTED": "Rogue DHCP Server Detected",
    "SW_LACPD_TIMEOUT":              "Switch LACP Timeouts",
    # SW_PORT_DOWN is scored only on core / distribution devices (see
    # ROLE_CONDITIONAL_EVENTS). The label hints at the filter so users
    # don't wonder why their giant access-port-flap count isn't dominating.
    "SW_PORT_DOWN":                  "Core/Dist port down",
}

def format_event_label(etype):
    """Return the human-friendly display label for an event type, falling
    back to the raw identifier if no override is registered."""
    if not etype:
        return ""
    return EVENT_DISPLAY_NAMES.get(etype, etype)


def format_site(site_id, site_names):
    """Return the display label for a site_id. Uses the org's site_names
    map (fetched at collection time) when present; falls back to the
    first 8 chars of the UUID when the name is missing — either because
    site_names wasn't collected (old saved JSON) or the specific site
    isn't in the map (created after collection, etc.).

    site_names: dict from per-org result. None or empty is fine.
    site_id:    UUID string. None/empty returns "".
    """
    if not site_id:
        return ""
    if site_names:
        name = site_names.get(site_id)
        if name:
            return name
    return site_id[:8]

# Sev 3 flat-penalty configuration (only applies in -i mode).
# If total sev3 events for an org > threshold, deduct penalty from events
# sub-score. Otherwise no penalty.
SEV3_PENALTY_THRESHOLD = 10
SEV3_PENALTY_POINTS = 10


# ── Rate limiter (same as audit.py) ─────────────────────────────────────────

class RateLimiter:
    def __init__(self):
        self.timestamps = []
        self.total_calls = 0
        # Per-phase call attribution. Phases form a stack so nested calls
        # (e.g. analyze_vc_preprovisioning makes inventory calls inside the
        # best_practice phase) attribute to the innermost active phase.
        # Reset per-org via reset_phase_counts().
        self._phase_stack = []
        self.phase_counts = {}  # phase_name -> int

    def wait_if_needed(self):
        now = time.time()
        cutoff = now - 3600
        self.timestamps = [t for t in self.timestamps if t > cutoff]
        if len(self.timestamps) >= SAFE_THRESHOLD:
            oldest = self.timestamps[0]
            sleep_for = oldest - cutoff + 1
            print(f"\n  ** Rate limit: {len(self.timestamps)} calls in last hour. "
                  f"Sleeping {sleep_for:.0f}s **", flush=True)
            time.sleep(sleep_for)

    def record(self):
        self.timestamps.append(time.time())
        self.total_calls += 1
        # Attribute this call to the innermost active phase (if any).
        if self._phase_stack:
            phase = self._phase_stack[-1]
            self.phase_counts[phase] = self.phase_counts.get(phase, 0) + 1

    # Phase tracking — call enter_phase("stats") / exit_phase() around each
    # logical block in the per-org loop. Uses a stack so nested helpers
    # attribute to their parent's phase, not orphaned.
    def enter_phase(self, name):
        self._phase_stack.append(name)

    def exit_phase(self):
        if self._phase_stack:
            self._phase_stack.pop()

    def reset_phase_counts(self):
        # Call at the start of each org so phase_counts reflects only that org.
        self.phase_counts = {}
        self._phase_stack = []


rate = RateLimiter()


# ── API helpers ──────────────────────────────────────────────────────────────

def api_get(session, base_url, path, params=None, timeout=30, retry_on_timeout=True):
    """Authenticated GET with rate-limit, 429 retry, and optional timeout retry.

    Parameters:
      timeout: per-call HTTP read timeout in seconds. Default 30s works for
        most endpoints; slow aggregation endpoints (e.g. /insights/sites-sle
        on large orgs) can override this.
      retry_on_timeout: if True, on requests.ReadTimeout retry the call ONCE
        with 2× the original timeout. Covers the case where server-side
        aggregation briefly exceeds our window but would succeed with more
        headroom. Turn off for calls where timing must be predictable.
    """
    rate.wait_if_needed()
    url = f"{base_url}{path}"
    try:
        resp = session.get(url, params=params, timeout=timeout)
    except requests.exceptions.ReadTimeout:
        if not retry_on_timeout:
            raise
        # Server is slow; retry with 2× timeout. Most backend-slow cases
        # succeed comfortably inside this window.
        rate.record()  # original attempt counted against rate limit
        bigger = timeout * 2
        print(f"\n  read timeout after {timeout}s; retrying with {bigger}s...",
              end="", flush=True)
        resp = session.get(url, params=params, timeout=bigger)
    rate.record()
    if resp.status_code == 429:
        retry = int(resp.headers.get("Retry-After", 10))
        print(f"\n  429 rate limited, waiting {retry}s...", end="", flush=True)
        time.sleep(retry)
        resp = session.get(url, params=params, timeout=timeout)
        rate.record()
    resp.raise_for_status()
    return resp.json()


def api_get_cursor_url(session, base_url, cursor_url):
    """Follow a next_cursor URL directly, preserving the original encoding.

    Mist next_cursor URLs contain pre-encoded params (e.g. search_after with
    JSON brackets) that get corrupted if unpacked and re-encoded via requests'
    params dict. This helper appends the relative cursor URL to base_url and
    sends it as-is.
    """
    rate.wait_if_needed()
    # next_cursor is a relative path like /api/v1/orgs/.../...?param=...
    if cursor_url.startswith("http"):
        url = cursor_url
    else:
        url = f"{base_url}{cursor_url}"
    resp = session.get(url, timeout=30)
    rate.record()
    if resp.status_code == 429:
        retry = int(resp.headers.get("Retry-After", 10))
        print(f"\n  429 rate limited, waiting {retry}s...", end="", flush=True)
        time.sleep(retry)
        resp = session.get(url, timeout=30)
        rate.record()
    resp.raise_for_status()
    return resp.json()


def get_org_name(session, base_url, org_id):
    try:
        data = api_get(session, base_url, f"/api/v1/orgs/{org_id}")
        return data.get("name", org_id[:8])
    except Exception:
        return org_id[:8]


def get_org_stats(session, base_url, org_id):
    return api_get(session, base_url, f"/api/v1/orgs/{org_id}/stats")


def get_sites(session, base_url, org_id, page_size=1000, max_pages=20):
    """Fetch all sites for an org as a {site_id: name} mapping.

    The /orgs/{org_id}/sites endpoint paginates with `?page=N&limit=K`. We
    loop pages until a page returns fewer than `limit` results (the
    canonical "no more pages" signal in Mist v1). max_pages caps total
    pages defensively in case the endpoint never short-circuits — a hard
    ceiling avoids unbounded loops if the API misbehaves.

    Each site dict has shape {id, name, address, latlng, org_id, ...}.
    We extract just id → name. Sites missing a name or id are skipped
    (the dashboard falls back to the short id when a name is absent).

    Failures (HTTP error, network, parse) are caught at the call site
    in main() — this function lets exceptions propagate.

    Returns:
        {site_id: site_name} dict. Empty dict if no sites.
    """
    sites = {}
    for page in range(1, max_pages + 1):
        data = api_get(
            session, base_url,
            f"/api/v1/orgs/{org_id}/sites",
            {"limit": page_size, "page": page},
        )
        # The endpoint returns a list directly (no wrapper envelope)
        if not isinstance(data, list) or not data:
            break
        for site in data:
            sid = site.get("id")
            name = site.get("name")
            if sid and name:
                sites[sid] = name
        # Short page → done. Avoids one final empty request.
        if len(data) < page_size:
            break
    return sites


def get_device_status_counts(session, base_url, org_id):
    """Switch/AP counts split by inventory status.

    /inventory/search covers everything the org has claimed, including
    devices sitting in stock that were never assigned to a site. Counting
    those as "total" inflates the fleet badly (an org can hold thousands of
    spares), so we query each status separately and report
    deployed = connected + disconnected. Unassigned stock is reported
    separately and never folded into the fleet total.

    Each count is one call with limit=1, reading `total` from the response.

    Guard: if the `status` filter were ignored, every query would return the
    unfiltered total. We detect that (connected == disconnected == inventory
    total) and return None for the split rather than numbers that look
    plausible but are wrong.

    Returns {"switch": {...}, "ap": {...}} with keys: inventory, connected,
    disconnected, unassigned, deployed, other. Any value may be None.
    """
    def _total(dtype, status=None):
        params = {"type": dtype, "limit": 1}
        if status:
            params["status"] = status
        try:
            d = api_get(session, base_url, f"/api/v1/orgs/{org_id}/inventory/search", params)
            t = d.get("total") if isinstance(d, dict) else None
            return int(t) if isinstance(t, (int, float)) else None
        except Exception:
            return None

    out = {}
    for dtype in ("switch", "ap"):
        inv = _total(dtype)
        conn = _total(dtype, "connected")
        disc = _total(dtype, "disconnected")
        unassigned = _total(dtype, "unassigned")
        if inv and conn == inv and disc == inv:      # status filter ignored
            conn = disc = unassigned = None
        deployed = (conn + disc) if None not in (conn, disc) else None
        other = None
        if None not in (inv, conn, disc) and unassigned is not None:
            other = max(0, inv - conn - disc - unassigned)
        out[dtype] = {"inventory": inv, "connected": conn, "disconnected": disc,
                      "unassigned": unassigned, "deployed": deployed, "other": other}
    return out


def get_marvis_actions(session, base_url, org_id, limit=100):
    """
    Marvis Actions via the labs suggestions endpoint with server-side grouping.
    Returns category → symptom → impact_scope → count breakdown plus total.

    Endpoint: /api/v1/labs/orgs/{org_id}/suggestions
    Query: group_by_category_symptom (server-side aggregation)
    """
    return api_get(session, base_url,
                   f"/api/v1/labs/orgs/{org_id}/suggestions",
                   {
                       "active": "true",
                       "display_priority": "high",
                       "query": "group_by_category_symptom",
                   })


def get_event_counts(session, base_url, org_id, device_type="switch", duration="7d"):
    """Get event counts by type using the /devices/events/count endpoint."""
    return api_get(session, base_url,
                   f"/api/v1/orgs/{org_id}/devices/events/count",
                   {"device_type": device_type, "distinct": "type", "duration": duration})


# Threshold above which an event type is too voluminous to score precisely.
# Above this, the event-scoring design applies a flat per-type penalty rather
# than fetching individual events for role weighting.
HIGH_VOLUME_THRESHOLD = 1000

# SLE cell-degradation threshold. A (site, metric) cell with a value strictly
# below this counts as degraded for the cell-fraction SLE score; a cell at or
# above this counts as healthy. Set to 0.90 (rather than 1.0) so trivial dips
# (e.g. switch-throughput 0.997 — essentially perfect) don't pollute the
# degraded-cell count. Real degradations land well below 0.90.
SLE_DEGRADED_THRESHOLD = 0.90

# ── Internal events endpoint (used only when -i / --internal flag is set) ──
# This is a Mist-internal HTTP endpoint that requires VPN access and trusts
# source IP (no Authorization header). Much faster than the public API for
# bulk event retrieval, but only reachable from inside the corporate network.
#
# Without -i, the watchdog uses the public-API hybrid scoring path (count
# pre-screen + flat penalty for high-vol + low-vol /search). That path is
# unchanged and remains the default for portability.
INTERNAL_EVENTS_URL = os.environ.get("MIST_INTERNAL_EVENTS_URL", "")
INTERNAL_EVENTS_HOSTNAME = ""

# Internal endpoint for per-VC config state. Different host from events
# (`<internal-host>`, no `internal-` prefix); the path itself
# contains `/internal/`. No auth required — gated by being on the internal
# network. Used only when -i is set; the public-API path (per-VC /vc calls)
# remains the default. Each call returns vcsetup_info.preprovisioned, which
# replaces 1 of the ~1448 calls/org that the public path costs for big VC
# fleets.
INTERNAL_VC_URL_TEMPLATE = os.environ.get("MIST_INTERNAL_VC_URL_TEMPLATE", "")
INTERNAL_VC_HOSTNAME = ""

# Throttling for the internal endpoint. Per-page courtesy delay only;
# no inter-org delay (was 5s, removed — internal endpoint has no rate limit
# we've observed in practice, and the wall-clock cost across 251 orgs was
# 21 minutes for no benefit).
INTERNAL_INTER_PAGE_DELAY_MS = 100      # sleep between pages within an org


def _internal_endpoint_reachable(hostname=None):
    """Quick DNS-resolution preflight for an internal endpoint.

    Run once at startup when -i is set so we fail fast (with a clear error)
    rather than failing per-org later. We just check DNS resolution; if the
    hostname resolves we assume the endpoint is reachable. A more thorough
    check would do an HTTP HEAD, but the endpoint may not respond to HEAD
    and we don't want a slow startup probe — DNS failure is the typical
    "not on VPN" signature anyway.

    `hostname` defaults to the global01 internal events host for back-compat.
    Pass a different hostname to test per-cloud internal URLs.
    """
    import socket
    if hostname is None:
        hostname = INTERNAL_EVENTS_HOSTNAME
    try:
        socket.gethostbyname(hostname)
        return True
    except socket.gaierror:
        return False


def _internal_hosts_for_clouds(base_urls):
    """For a set of cloud base_urls, return the set of internal hostnames
    that -i will reach. Used by the startup preflight to test only the
    hostnames the run will actually use, not a hardcoded global01 host.

    Both the events host and the VC host are included since both are
    contacted when -i is set. Hosts that aren't in CLOUDS (i.e. orgs
    pointed at custom or unrecognized URLs) are skipped silently — the
    caller will see a per-org error if their fetch fails.
    """
    from urllib.parse import urlparse
    hosts = set()
    for base_url in base_urls:
        for cfg in CLOUDS.values():
            if cfg["base_url"] != base_url:
                continue
            events_url = cfg.get("internal_url")
            if events_url:
                h = urlparse(events_url).hostname
                if h:
                    # Strip trailing FQDN dot — DNS treats `foo.bar.` and
                    # `foo.bar` as the same name, but the dot is ugly in
                    # error messages.
                    hosts.add(h.rstrip("."))
            vc_host = cfg.get("internal_vc_host")
            if vc_host:
                hosts.add(vc_host.rstrip("."))
            break
    return hosts


def fetch_all_events_role_weighted(org_id, duration="7d", page_size=1000,
                                     max_pages=10000, base_url=None):
    """Fetch scored switch events for an org from the internal endpoint and
    aggregate into role-weighted per-event-type counts.

    Used only when -i / --internal is set. The internal endpoint has no
    rate limit but we add INTERNAL_INTER_PAGE_DELAY_MS between pages to
    be courteous.

    The internal events URL varies per cloud (each cloud has its own
    <internal-events-host> hostname). If `base_url` is passed, we look up the
    matching internal URL from CLOUDS. If not, we fall back to the
    INTERNAL_EVENTS_URL constant (global01) for back-compat.

    Server-side filter: requests only event types in EVENT_SEVERITY
    (~43 types) via the `type=` query parameter. Avoids paginating through
    millions of lifecycle events (SW_PORT_UP, SW_DOT1XD_USR_AUTHENTICATED,
    etc.) for orgs with high event volume. Cuts runtime drastically with
    no scoring impact.

    For each event:
      - Look up severity weight from EVENT_SEVERITY
      - If `model` matches ROLE_CORE_DIST_PATTERN (EX4650 / QFX5120 /
        QFX5130 / QFX5700), multiply count by ROLE_MULTIPLIER (1.5)
      - Otherwise count = 1.0

    Aggregated weighted counts feed the existing severity-weighted log
    curve in score_events_internal.

    Returns:
        {
          "weighted_counts": {event_type: float, ...},
          "raw_counts":      {event_type: int, ...},
          "core_dist_events": int,
          "total_events":    int,
          "pages_fetched":   int,
          "truncated":       bool,
          "elapsed_seconds": float,
        }

    No Authorization header — the internal endpoint trusts source IP. Uses
    a fresh requests.Session() rather than the watchdog's authenticated
    session so we don't accidentally leak the API token to an internal URL.
    """
    if not requests:
        raise RuntimeError("requests not available")
    sess = requests.Session()
    # Explicitly do NOT add an Authorization header — the internal endpoint
    # rejects auth-bearing requests on some configurations.

    weighted = defaultdict(float)
    raw = defaultdict(int)
    core_dist_events = 0
    total_events = 0
    pages = 0
    truncated = False
    start_time = time.time()
    # Per-site event aggregation for the "Worst Sites by Critical Events"
    # sidebar section. Keyed by site_id; each entry tracks weighted points
    # and per-event-type counts for events in WORST_SITE_EVENT_TYPES. Only
    # populated for events that pass all other filters (including the
    # ROLE_CONDITIONAL_EVENTS access-port-skip).
    #
    # Shape: {site_id: {"weighted_points": float, "event_counts": {etype: int}}}
    per_site_events = defaultdict(lambda: {"weighted_points": 0.0,
                                            "event_counts": defaultdict(int)})

    # Port-flap dedup: a single SW_PORT_DOWN port can flap thousands of
    # times in 7 days and would otherwise dominate the org's events score.
    # Cap at PORT_FLAP_CAP events per (device, port) pair — beyond that,
    # additional SW_PORT_DOWN events are skipped entirely (org-level
    # scoring AND per-site ranking).
    #
    # Defensive fall-through: if an event lacks device_id or port_id
    # (the fields used to build the key), the event counts normally so
    # we don't accidentally drop legitimately-rare events that happen
    # to be missing metadata.
    #
    # Counter shape: {(device_id, port_id): seen_count}
    port_flap_seen = defaultdict(int)
    flap_skipped = 0   # diagnostic — how many events were dropped by the cap

    # Server-side type filter: only fetch sev 4 and sev 5 events. Sev 3 is
    # handled separately via the public /count data with a flat penalty,
    # so we don't waste internal-endpoint pagination on those types.
    # Sev 1 and 2 aren't in EVENT_SEVERITY at all (intentionally excluded).
    type_filter = ",".join(sorted(
        t for t, sev in EVENT_SEVERITY.items() if sev >= 4
    ))

    # Initial URL with parameters baked in. Subsequent pages use the `next`
    # URL the server returns (already has search_after embedded).
    params = {
        "org_id": org_id,
        "device_type": "switch",
        "duration": duration,
        "limit": page_size,
        "type": type_filter,
    }
    # Per-cloud internal URL — looked up from the CLOUDS registry when
    # base_url is provided. Falls back to the global01 default for older
    # call sites that haven't been updated yet.
    next_url = (cloud_internal_events_url(base_url) if base_url else None) or INTERNAL_EVENTS_URL

    # Per-page retry config. Only retries transient failures (timeouts,
    # connection errors, HTTP 5xx). 4xx errors fail fast — they're
    # deterministic and retrying won't help. Keeps pages already fetched
    # if a later page fails (per-page granularity, not per-org).
    MAX_PAGE_ATTEMPTS = 5
    RETRY_BACKOFF_SECONDS = [1, 2, 4, 8]   # waits before attempts 2, 3, 4, 5

    while True:
        attempt = 0
        last_error = None
        resp = None
        while attempt < MAX_PAGE_ATTEMPTS:
            attempt += 1
            try:
                if pages == 0:
                    resp = sess.get(next_url, params=params, timeout=60)
                else:
                    # Subsequent pages: server returns full URL with all params
                    resp = sess.get(next_url, timeout=60)
                # Treat 5xx as retry-able; 4xx as terminal
                if 500 <= resp.status_code < 600:
                    last_error = f"HTTP {resp.status_code}"
                    resp = None
                else:
                    resp.raise_for_status()  # raises on 4xx
                    break  # success — exit retry loop
            except requests.exceptions.Timeout as e:
                last_error = f"timeout ({e.__class__.__name__})"
            except requests.exceptions.ConnectionError as e:
                last_error = f"connection error ({str(e)[:60]})"
            except requests.exceptions.HTTPError:
                # 4xx — don't retry, propagate up
                raise
            # Sleep before next attempt (skip after the last attempt)
            if attempt < MAX_PAGE_ATTEMPTS:
                wait = RETRY_BACKOFF_SECONDS[attempt - 1]
                print(f"\n      [retry {attempt}/{MAX_PAGE_ATTEMPTS}] page {pages + 1}: "
                      f"{last_error}, waiting {wait}s", flush=True)
                time.sleep(wait)
        if resp is None:
            # All retries exhausted — propagate so the per-org try/except
            # in main() catches it and skips this org with neutral score.
            raise RuntimeError(
                f"internal endpoint failed after {MAX_PAGE_ATTEMPTS} attempts "
                f"on page {pages + 1}: {last_error}"
            )

        data = resp.json()
        pages += 1

        results = data.get("results", []) if isinstance(data, dict) else []
        for ev in results:
            etype = ev.get("type")
            if not etype:
                continue
            # Defensive: server filter should already exclude unscored types,
            # but skip-on-miss anyway in case of stray records.
            tier = EVENT_SEVERITY.get(etype)
            if tier is None:
                continue
            cnt = ev.get("count", 1) or 1
            model = ev.get("model", "") or ""
            is_core_dist = _is_core_dist_model(model)
            # Role-conditional events (e.g. SW_PORT_DOWN) only score on core
            # / distribution. On access they're skipped entirely so noisy
            # client-port flapping doesn't pollute the events score.
            if etype in ROLE_CONDITIONAL_EVENTS and not is_core_dist:
                continue
            # Port-flap dedup: cap SW_PORT_DOWN to PORT_FLAP_CAP events per
            # (device, port) pair. A chronically-bad port can flap
            # thousands of times in 7d; counting all of them lets one bad
            # port dominate the events score. The cap keeps the "bad port"
            # signal but prevents that signal from drowning out other
            # problems. If device_id or port_id is missing from the event,
            # fall through to normal counting — losing a rare event would
            # be worse than potentially under-deduping.
            if etype == "SW_PORT_DOWN":
                device_id = ev.get("device_id") or ev.get("mac") or ""
                port_id = ev.get("port_id") or ""
                if device_id and port_id:
                    key = (device_id, port_id)
                    if port_flap_seen[key] >= PORT_FLAP_CAP:
                        flap_skipped += cnt
                        continue
                    # Increment by cnt (the event's count field). A single
                    # record may represent multiple aggregated occurrences;
                    # we count those toward the cap rather than treating
                    # the API's grouping decisions as canonical 1's.
                    port_flap_seen[key] += cnt
            raw[etype] += cnt
            total_events += cnt
            if is_core_dist:
                weighted[etype] += cnt * ROLE_MULTIPLIER
                core_dist_events += cnt
            else:
                weighted[etype] += cnt
            # Per-site bucketing for the "Worst Sites by Critical Events"
            # sidebar section. Only counts events in WORST_SITE_EVENT_TYPES
            # (all sev 5 + SW_PORT_DOWN). The role-conditional skip above
            # already prevents access SW_PORT_DOWN from reaching this code.
            if etype in WORST_SITE_EVENT_TYPES:
                site_id = ev.get("site_id")
                if site_id:
                    sev_weight = EVENT_SEVERITY_WEIGHT.get(tier, 0)
                    bucket = per_site_events[site_id]
                    bucket["weighted_points"] += cnt * sev_weight
                    bucket["event_counts"][etype] += cnt

        next_url = data.get("next") if isinstance(data, dict) else None
        if not next_url:
            break
        if pages >= max_pages:
            truncated = True
            break

        # Inter-page courtesy delay
        if INTERNAL_INTER_PAGE_DELAY_MS > 0:
            time.sleep(INTERNAL_INTER_PAGE_DELAY_MS / 1000.0)

    # Convert per_site_events to a regular dict for JSON serialization.
    # Inner event_counts dicts also need to be regular dicts.
    per_site_events_out = {
        sid: {
            "weighted_points": round(bucket["weighted_points"], 2),
            "event_counts":    dict(bucket["event_counts"]),
        }
        for sid, bucket in per_site_events.items()
    }

    return {
        "weighted_counts": {k: round(v, 2) for k, v in weighted.items()},
        "raw_counts":      dict(raw),
        "core_dist_events": core_dist_events,
        "total_events":    total_events,
        "per_site_events": per_site_events_out,
        # Diagnostic: count of SW_PORT_DOWN events dropped by the
        # per-(device, port) cap. Surfaces "we deduplicated this many
        # spam flaps" in logs and (optionally) the dashboard's events
        # detail. Bounded by how many flaps a chronically-bad port did.
        "port_flap_skipped": flap_skipped,
        "pages_fetched":   pages,
        "truncated":       truncated,
        "elapsed_seconds": round(time.time() - start_time, 1),
    }


def score_events_internal(internal_data, num_sites, sev3_total_count=0):
    """Score events using the internal-fetch role-weighted counts.

    Drops the high-volume penalty entirely — every event flows through
    the curve via its weighted count. The per-severity log cap stays
    in place (LOG_COUNT_CAP_BY_SEVERITY) to prevent a single chatty
    event type from dominating the score.

    Sev 3 events are NOT fetched from the internal endpoint (would
    require paginating potentially huge volumes). Instead they're
    counted via the public /count response (fetched separately in main)
    and applied here as a flat penalty:

        if sev3_total_count > SEV3_PENALTY_THRESHOLD:
            score -= SEV3_PENALTY_POINTS  (clamped to 0)

    Returns the same shape as score_events() so the rest of the pipeline
    (HTML, handoff, etc.) sees a consistent contract. Fields specific to
    the hybrid path (high_vol_event_types, score_pre_penalty,
    high_vol_penalty) are filled with neutral values to maintain
    back-compat without misrepresenting what happened.
    """
    weighted_counts = (internal_data or {}).get("weighted_counts") or {}
    detail = _score_events_one_method(weighted_counts, num_sites,
                                       label="internal_per_event")
    base_score = detail["score_log"] if EVENT_SCORE_MODE == "log" else detail["score_linear"]

    # Sev 3 flat penalty (only applies in -i mode)
    sev3_penalty = 0
    if sev3_total_count > SEV3_PENALTY_THRESHOLD:
        sev3_penalty = SEV3_PENALTY_POINTS
    final_score = max(0, base_score - sev3_penalty)

    return {
        "score":             final_score,
        "score_pre_penalty": base_score,
        "high_vol_penalty":  sev3_penalty,   # repurposed: now reports sev3 penalty
        "high_vol_event_types":  [],
        "sev3_total_count":  sev3_total_count,
        "sev3_penalty_applied": sev3_penalty > 0,
        "low_vol_score_detail":  detail,
        "low_vol_role_weighted": True,
        "low_vol_meta": {
            "pages_fetched":    (internal_data or {}).get("pages_fetched", 0),
            "core_dist_events": (internal_data or {}).get("core_dist_events", 0),
            "total_events":     (internal_data or {}).get("total_events", 0),
            "truncated":        (internal_data or {}).get("truncated", False),
        },
        "raw_points_log":    detail["raw_points_log"],
        "raw_points_linear": detail["raw_points_linear"],
        "ppsd_log":          detail["ppsd_log"],
        "ppsd_linear":       detail["ppsd_linear"],
        "top_events":        detail["top_events"],
        "events_matched":    detail["events_matched"],
        "events_unmatched":  detail["events_unmatched"],
        "active_mode":       EVENT_SCORE_MODE,
        "scoring_path":      "internal_per_event",   # marker for HTML
        # Per-site critical-event aggregation (only populated on -i path).
        # Used by the sidebar "Worst Sites by Critical Events" section.
        # Shape: {site_id: {weighted_points: float, event_counts: {etype: int}}}.
        # On non-i collection paths this key is absent and the sidebar
        # section is hidden gracefully.
        "per_site_events":   (internal_data or {}).get("per_site_events") or {},
    }


def fetch_low_volume_events(session, base_url, org_id, event_types,
                             device_type="switch", duration="7d",
                             page_size=1000, max_pages=200):
    """Paginated /devices/events/search with comma-separated type filter.

    Used for the low-volume side of the event-scoring design: each listed
    event type has fewer than HIGH_VOLUME_THRESHOLD instances per the /count
    pre-screen, so the total volume across all of them is bounded and
    paginating through them is cheap. We aggregate per-event into both raw
    counts (matches /count) and role-weighted counts (multiplier from each
    event's `model` field).

    Verified API quirks (see fetch_per_event_counts history for details):
      - Comma-list works: type=A,B,C returns interleaved events.
      - device_type=switch IS a valid query filter.
      - Pagination cursor field is `next_cursor` (not `next`); value is a
        relative URL.
      - Mist's next_cursor URL drops some original params on later pages, so
        we re-issue with our base_params + extracted search_after rather than
        following the cursor URL blindly.

    Args:
      event_types: list of event type strings to include. If empty, returns
                    empty result without making any API calls.

    Returns:
        {
          "counts":          {event_type: count, ...},
          "weighted_counts": {event_type: float, ...},   # role-weighted
          "core_dist_events": int,
          "total_events":    int,
          "pages_fetched":   int,
          "truncated":       bool,
        }
    """
    if not event_types:
        return {"counts": {}, "weighted_counts": {}, "core_dist_events": 0,
                "total_events": 0, "pages_fetched": 0, "truncated": False}

    counts = defaultdict(int)
    weighted = defaultdict(float)
    core_dist_events = 0
    total_events = 0
    pages = 0
    truncated = False

    base_params = {
        "device_type": device_type,
        "duration": duration,
        "limit": page_size,
        "type": ",".join(event_types),    # comma-list filter
    }
    data = api_get(session, base_url,
                   f"/api/v1/orgs/{org_id}/devices/events/search",
                   base_params, timeout=60)
    pages += 1

    while True:
        results = data.get("results", []) if isinstance(data, dict) else []
        for ev in results:
            etype = ev.get("type")
            if not etype:
                continue
            # Defensive client-side device_type filter (server-side should
            # already do this, but cheap to verify)
            ev_dtype = ev.get("device_type", "")
            if device_type and ev_dtype and ev_dtype != device_type:
                continue
            model = ev.get("model", "")
            cnt = ev.get("count", 1) or 1
            is_core_dist = _is_core_dist_model(model)
            # Role-conditional events (SW_PORT_DOWN etc.) only score on
            # core/dist — skip on access entirely.
            if etype in ROLE_CONDITIONAL_EVENTS and not is_core_dist:
                continue
            counts[etype] += cnt
            total_events += cnt
            if is_core_dist:
                weighted[etype] += cnt * ROLE_MULTIPLIER
                core_dist_events += cnt
            else:
                weighted[etype] += cnt

        # Pagination via search_after extracted from next_cursor
        next_cursor_val = (data.get("next_cursor") or data.get("next")) \
            if isinstance(data, dict) else None
        has_more_val = data.get("has_more", False) if isinstance(data, dict) else False
        if not next_cursor_val:
            if has_more_val:
                truncated = True
            break
        if pages >= max_pages:
            truncated = True
            break
        try:
            qs = parse_qs(urlparse(next_cursor_val).query)
            if "search_after" not in qs:
                truncated = True
                break
            next_params = dict(base_params)
            next_params["search_after"] = qs["search_after"][0]
        except Exception:
            # Fall back to following cursor URL directly
            data = api_get_cursor_url(session, base_url, next_cursor_val)
            pages += 1
            continue
        data = api_get(session, base_url,
                       f"/api/v1/orgs/{org_id}/devices/events/search",
                       next_params, timeout=60)
        pages += 1

    return {
        "counts": dict(counts),
        "weighted_counts": {k: round(v, 2) for k, v in weighted.items()},
        "core_dist_events": core_dist_events,
        "total_events": total_events,
        "pages_fetched": pages,
        "truncated": truncated,
    }


def get_templates(session, base_url, org_id):
    """Get all network templates for an org."""
    templates = []
    page = 1
    while True:
        data = api_get(session, base_url,
                       f"/api/v1/orgs/{org_id}/networktemplates",
                       {"limit": 100, "page": page})
        if isinstance(data, list):
            templates.extend(data)
            if len(data) < 100:
                break
        else:
            break
        page += 1
    return templates


def get_wired_sle(session, base_url, org_id, page_size=1000):
    """Get wired SLE per-site data for the org over the last 7 days.

    Endpoint: /api/v1/orgs/{org_id}/insights/sites-sle?sle=wired

    Real API response shape (verified against production data):
        {"results": [{site_id, num_switches, num_clients, switch-*, ...}, ...],
         "has_more": true|false, "next_cursor": "...", "total": int}

    Earlier code here read `data.get("data", [])` — the wrong key — and got
    silent empty pages on every paginate call. The real key is `results`.
    Defensive: still reads `data` as a fallback in case any cloud variant
    returns the older shape.

    Paginates with page=N until has_more is False. Mist caps actual response
    size around 200 sites per page even when limit=1000 is requested, so
    pagination is REQUIRED for orgs with >200 sites.
    """
    end = int(time.time())
    start = end - 7 * 24 * 3600
    all_results = []
    page = 1
    while True:
        # /insights/sites-sle aggregates 7d of wired SLE across every site.
        # On orgs with >100 sites this can take 45-90s server-side. Bump the
        # per-call timeout to 60s; api_get's retry_on_timeout will auto-extend
        # to 120s if the first attempt still times out.
        data = api_get(session, base_url,
                       f"/api/v1/orgs/{org_id}/insights/sites-sle",
                       {
                           "page": page,
                           "limit": page_size,
                           "start": start,
                           "end": end,
                           "sle": "wired",
                       },
                       timeout=60)
        # Real response key is `results`; some older responses used `data`
        results = (data.get("results") or data.get("data") or []
                   if isinstance(data, dict) else [])
        all_results.extend(results)
        if not (isinstance(data, dict) and data.get("has_more")):
            break
        page += 1
        if page > 100:  # safety cap (~100k sites)
            break
    # Return with both keys populated so any caller works
    return {"results": all_results, "data": all_results,
            "total": len(all_results),
            "window_start": start, "window_end": end}


def get_template_detail(session, base_url, org_id, tid):
    return api_get(session, base_url,
                   f"/api/v1/orgs/{org_id}/networktemplates/{tid}")


def get_all_switches(session, base_url, org_id):
    """Paginate switch inventory using cursor-based pagination.

    The /inventory/search endpoint returns next_cursor as a full relative URL
    with pre-encoded params (search_after contains JSON brackets that break if
    re-encoded by requests). We follow the cursor URL directly via
    api_get_cursor_url to preserve the original encoding.

    VC detection: if `members` array has > 1 entries, it's a virtual chassis.
    """
    switches = []
    next_cursor = None
    page_num = 0
    while True:
        page_num += 1
        if next_cursor:
            data = api_get_cursor_url(session, base_url, next_cursor)
        else:
            data = api_get(session, base_url,
                           f"/api/v1/orgs/{org_id}/inventory/search",
                           {"limit": 1000, "type": "switch", "master": "true"})

        results = data.get("results", []) if isinstance(data, dict) else data

        for d in results:
            members = d.get("members", [])
            is_vc = len(members) > 1
            vc_mac = d.get("vc_mac", "") or (d.get("master_mac", "") if is_vc else "")
            switches.append({
                "mac": d.get("mac", ""),
                "name": d.get("name", ""),
                "model": d.get("model", ""),
                "version": d.get("version", ""),
                "site_id": d.get("site_id", ""),
                "status": d.get("status", ""),
                "vc_mac": vc_mac,
                "is_vc": is_vc,
                "member_count": len(members),
                "master": d.get("master", False),
            })

        # Pagination: this endpoint returns a `next` field with a fully-formed
        # relative URL. Older Mist endpoints used `next_cursor` and `has_more`
        # — fall back to those for compatibility, but `next` is the primary
        # signal seen on /inventory/search.
        next_url = None
        if isinstance(data, dict):
            next_url = data.get("next") or data.get("next_cursor")
        if not next_url:
            break
        next_cursor = next_url
        # Safety cap (~100k switches at limit=1000/page)
        if page_num > 100:
            print(f" [pagination cap hit at {len(switches)} switches]", end="", flush=True)
            break
    return switches


def get_vc_masters(session, base_url, org_id):
    """Get VC masters with vc_mac populated. Mirrors audit.py exactly.

    Uses the inventory-search API filter `master=true&vc_mac=true` so the
    server returns ONLY VC master records that have a vc_mac. This is a
    much tighter denominator than walking get_all_switches() and filtering
    by `is_vc` (which counts every multi-member entry, even ones missing
    the vc_mac that downstream API calls require).

    Match between audit.py and the watchdog matters: BPDU/Storm/ProtRE/vMAC/
    preprov scoring only makes sense if both tools use the same VC list.

    Returns list of dicts:
        {"vc_mac": ..., "site_id": ..., "name": ..., "model": ...,
         "members": int, "status": ...}
    """
    vcs = []
    next_cursor = None
    page_num = 0
    while True:
        page_num += 1
        if next_cursor:
            data = api_get_cursor_url(session, base_url, next_cursor)
        else:
            data = api_get(session, base_url,
                           f"/api/v1/orgs/{org_id}/inventory/search",
                           {"limit": 1000, "type": "switch", "master": "true"})

        results = data.get("results", []) if isinstance(data, dict) else data
        for d in results:
            vc_mac = d.get("vc_mac")
            site_id = d.get("site_id")
            if vc_mac and site_id:
                vcs.append({
                    "vc_mac": vc_mac,
                    "site_id": site_id,
                    "name": d.get("name", vc_mac),
                    "model": d.get("model", ""),
                    "members": len(d.get("members", [])),
                    "status": d.get("status", ""),
                })

        # Same pagination pattern as get_all_switches — `next` is primary.
        next_url = None
        if isinstance(data, dict):
            next_url = data.get("next") or data.get("next_cursor")
        if not next_url:
            break
        next_cursor = next_url
        if page_num > 100:
            break
    return vcs


def paginate_sites(session, base_url, org_id):
    """Return list of (site_name, networktemplate_id_or_None)."""
    sites = []
    page = 1
    while True:
        data = api_get(session, base_url, f"/api/v1/orgs/{org_id}/sites",
                       {"limit": 200, "page": page})
        for s in data:
            sites.append((s.get("name", ""), s.get("networktemplate_id")))
        if len(data) < 200:
            break
        page += 1
    return sites


# ── Analysis functions ───────────────────────────────────────────────────────

def parse_junos_version(ver_str):
    if not ver_str:
        return None
    m = VERSION_RE.search(ver_str)
    if not m:
        return None
    major, minor, release = int(m.group(1)), int(m.group(2)), int(m.group(3))
    service = int(m.group(4)) if m.group(4) else None
    return (major, minor, release, service)


def classify_firmware(ver_str):
    parsed = parse_junos_version(ver_str)
    if parsed is None:
        return "unknown"
    major, minor, release, service = parsed
    if service is None:
        return "non-sx"
    if (major, minor, release, service) >= BASELINE_VERSION:
        return "current"
    return "outdated"


def check_vc_preprovisioned(session, base_url, site_id, vc_mac):
    """Check if a single VC is preprovisioned.

    Hits /api/v1/sites/{site_id}/devices/{device_id}/vc and reads the
    `config_type` field. Returns a dict:
        {"status": True}    — config_type == "preprovisioned"
        {"status": False, "config_type": "<value>"}
                             — config_type was something else (e.g. "auto")
        {"status": None, "error": "<reason>"}
                             — couldn't determine (bad input, API error,
                                unexpected response shape)

    The richer return shape lets the analyzer surface error reasons to the
    operator instead of silently dropping them.

    The device_id for a VC is constructed using the Mist convention
    `00000000-0000-0000-1000-{vc_mac}` (the `1000` octet distinguishes
    a VC virtual device id from a standalone switch's id). Verified-
    correct approach taken from the existing audit.py helper.
    """
    if not site_id:
        return {"status": None, "error": "missing site_id"}
    if not vc_mac:
        return {"status": None, "error": "missing vc_mac"}
    device_id = f"00000000-0000-0000-1000-{vc_mac}"
    try:
        data = api_get(session, base_url,
                       f"/api/v1/sites/{site_id}/devices/{device_id}/vc")
    except Exception as e:
        # Truncate long exception messages so the audit list stays readable.
        msg = str(e)[:120]
        return {"status": None, "error": f"api error: {msg}"}
    if not isinstance(data, dict):
        return {"status": None, "error": "unexpected response shape"}
    config_type = data.get("config_type", "")
    if config_type == "preprovisioned":
        return {"status": True}
    if not config_type:
        # Endpoint returned a dict but no config_type field. Distinguished
        # from "config_type=auto" because it might mean a different VC state
        # (e.g. unconfigured) rather than an explicitly auto-elected VC.
        return {"status": None, "error": "config_type field missing in response"}
    return {"status": False, "config_type": config_type}


def analyze_vc_preprovisioning(session, base_url, vc_masters, max_workers=8):
    """Per-org VC preprovisioning analysis with error capture.

    Takes a list of VC masters from get_vc_masters() — the list is already
    filtered server-side to entries with a vc_mac. This matches audit.py's
    denominator exactly so BPDU/Storm/ProtRE/vMAC/preprov scoring is
    computed against the same VC set across both tools.

    For every CONNECTED VC, calls /sites/{site_id}/devices/{id}/vc in
    parallel to read the `config_type` field. Disconnected VCs are skipped
    — calling /vc on a disconnected device returns 404 (the endpoint reads
    runtime VC state, which only exists when the master is online).

    Returns:
        {
          "vc_total":           int,    # all VCs from get_vc_masters
          "vc_preprovisioned":  int,    # config_type == "preprovisioned"
          "vc_runtime_elected": int,    # config_type was something else
          "vc_check_errors":    int,    # connected VCs whose /vc call failed
          "vc_skipped_disconnected": int,  # disconnected VCs (skipped)
          "preprov_pct":        int,    # 0-100, against determinable subset
          "non_preprov_vcs":    list,   # for handoff/recommendations
          "errored_vcs":        list,   # connected VCs we couldn't determine
        }

    Score basis: preprov / (preprov + runtime_elected). Disconnected VCs
    are not in the denominator (we have no signal).
    """
    total = len(vc_masters)
    if total == 0:
        return {
            "vc_total": 0, "vc_preprovisioned": 0, "vc_runtime_elected": 0,
            "vc_check_errors": 0, "vc_skipped_disconnected": 0,
            "preprov_pct": 100,
            "non_preprov_vcs": [], "errored_vcs": [],
        }

    # Partition by status. Only "connected" gets the /vc call.
    vcs_to_check = [v for v in vc_masters if v.get("status") == "connected"]
    skipped_disconnected = total - len(vcs_to_check)

    if not vcs_to_check:
        return {
            "vc_total": total, "vc_preprovisioned": 0, "vc_runtime_elected": 0,
            "vc_check_errors": 0, "vc_skipped_disconnected": skipped_disconnected,
            "preprov_pct": 100,
            "non_preprov_vcs": [], "errored_vcs": [],
        }

    # idx → result dict from check_vc_preprovisioned
    check_results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {
            ex.submit(check_vc_preprovisioned, session, base_url,
                       vc.get("site_id"), vc.get("vc_mac")): i
            for i, vc in enumerate(vcs_to_check)
        }
        for fut in as_completed(futs):
            idx = futs[fut]
            try:
                check_results[idx] = fut.result()
            except Exception as e:
                check_results[idx] = {"status": None,
                                       "error": f"future exception: {str(e)[:120]}"}

    preprov = 0
    runtime_elected = 0
    errors = 0
    non_preprov_vcs = []
    errored_vcs = []
    for i, vc in enumerate(vcs_to_check):
        result = check_results.get(i) or {"status": None, "error": "no result"}
        status = result.get("status")
        if status is True:
            preprov += 1
        elif status is False:
            runtime_elected += 1
            non_preprov_vcs.append({
                "name": vc.get("name", "(unnamed)"),
                "vc_mac": vc.get("vc_mac", ""),
                "site_id": vc.get("site_id", ""),
                "member_count": vc.get("members", 0),
                "model": vc.get("model", ""),
                "config_type": result.get("config_type", ""),
            })
        else:
            errors += 1
            errored_vcs.append({
                "name": vc.get("name", "(unnamed)"),
                "vc_mac": vc.get("vc_mac", ""),
                "site_id": vc.get("site_id", ""),
                "model": vc.get("model", ""),
                "error": result.get("error", "unknown"),
            })

    determinable = preprov + runtime_elected
    # Floor, not round: 464/465 must not display as 100%.
    pct = (preprov * 100 // determinable) if determinable else 100

    return {
        "vc_total": total,
        "vc_preprovisioned": preprov,
        "vc_runtime_elected": runtime_elected,
        "vc_check_errors": errors,
        "vc_skipped_disconnected": skipped_disconnected,
        "preprov_pct": pct,
        "non_preprov_vcs": non_preprov_vcs,
        "errored_vcs": errored_vcs,
    }


def vc_preprov_view(vc_d):
    """Consistent VC-preprovisioning numbers for every display surface.

    The score is preprov / checked, where checked excludes VCs we couldn't
    determine (disconnected, or /vc call failed). Every label must use that
    same denominator and disclose the unchecked remainder. Recomputed from
    the counts so older saved JSON (which rounded) displays correctly too.
    """
    vc_d = vc_d or {}
    total = vc_d.get("vc_total", 0) or 0
    preprov = vc_d.get("vc_preprovisioned", 0) or 0
    runtime = vc_d.get("vc_runtime_elected", 0) or 0
    disconnected = vc_d.get("vc_skipped_disconnected", 0) or 0
    errors = vc_d.get("vc_check_errors", 0) or 0
    checked = preprov + runtime
    return {
        "total": total, "checked": checked, "preprov": preprov,
        "runtime": runtime, "disconnected": disconnected, "errors": errors,
        "unchecked": max(0, total - checked),
        "pct": (preprov * 100 // checked) if checked else None,
        "non_preprov": vc_d.get("non_preprov_vcs") or [],
    }


# ── Internal-endpoint VC preprov (only used when -i is set) ─────────────
#
# The public path above costs ~1 API call per connected VC, which can dominate
# the run for orgs with thousands of VCs (1448 calls = 99% of one observed
# run's API budget). The internal kafka endpoint returns the same
# preprovisioned bit for one VC per call but doesn't count against the
# public 5000/hr rate limit. Same call count, different bucket.
#
# Limitations vs the public path:
#   - The internal endpoint returns vcsetup_info.preprovisioned (bool).
#     We map True→"preprovisioned" status, False→"runtime_elected".
#     The public endpoint exposes the actual config_type string (e.g.
#     "auto"). Internal path can't surface the specific runtime-config-type
#     in non_preprov_vcs since it's not in the response.
#   - No auth required (internal network only). Requires VPN.
#   - Same parallel-fetch pattern (max_workers=8) as the public path.

def _check_vc_preprov_internal(internal_session, vc_mac, base_url=None):
    """Fetch preprovisioned flag for one VC from the internal kafka endpoint.

    Returns the same {status, error?} shape as check_vc_preprovisioned so
    the analyzer downstream stays uniform between public/internal paths.

    The internal VC URL varies per cloud — each cloud has its own
    `<internal-host>` host. If `base_url` is given we look up the matching
    host from CLOUDS. If `base_url` isn't given (legacy call site) we fall
    back to the global01 hardcoded URL for back-compat.
    """
    if not vc_mac:
        return {"status": None, "error": "missing vc_mac"}
    url = cloud_internal_vc_url(base_url, vc_mac) if base_url else None
    if not url:
        # Back-compat fallback — preserves the old single-cloud behavior
        # if a future call site forgets to thread base_url through.
        url = INTERNAL_VC_URL_TEMPLATE.format(vc_mac=vc_mac)
    try:
        resp = internal_session.get(url, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return {"status": None, "error": f"internal api error: {str(e)[:120]}"}
    if not isinstance(data, dict):
        return {"status": None, "error": "unexpected response shape"}
    # The kafka envelope wraps the device payload one level deep:
    #   { id, mac, org_id, site_id, when, device: { hostname, ..., vcsetup_info: {...} } }
    #
    # Semantics: the endpoint returns the live state. If we got a clean
    # response AND the vcsetup_info block exists AND preprovisioned is True,
    # the VC is preprovisioned. If vcsetup_info exists but preprovisioned is
    # absent/False/null, the VC is NOT preprovisioned (the block being there
    # at all means Mist has decided about preprov state — explicitly "no").
    #
    # If device or vcsetup_info itself is missing from the response, that's
    # an unexpected shape and we report it as an error rather than guessing
    # — preserves the distinction between "endpoint says not preprov" and
    # "endpoint didn't return expected data."
    device = data.get("device")
    if not isinstance(device, dict):
        return {"status": None, "error": "device block missing in response"}
    vcsetup = device.get("vcsetup_info")
    if not isinstance(vcsetup, dict):
        return {"status": None, "error": "device.vcsetup_info block missing in response"}
    preprov = vcsetup.get("preprovisioned")
    if preprov is True:
        return {"status": True}
    # vcsetup_info present, preprovisioned absent/False/null → not preprov.
    # config_type left empty since internal endpoint doesn't expose it.
    return {"status": False, "config_type": ""}


def analyze_vc_preprovisioning_internal(vc_masters, max_workers=8, base_url=None):
    """Internal-endpoint equivalent of analyze_vc_preprovisioning.

    Same result-dict shape as the public version — callers downstream
    don't need to branch on which path produced the data.

    Creates a fresh, unauthenticated requests.Session internally. Mirrors
    the pattern used by fetch_all_events_role_weighted — the internal
    endpoint trusts source IP and rejects auth-bearing requests on some
    configurations, so we avoid leaking the watchdog token to it.

    `base_url` is the cloud's external API URL (e.g. https://api.eu.mist.com).
    It's used to look up the matching internal VC host from CLOUDS. If
    omitted, falls back to the global01 hardcoded URL.

    Returns a tuple (result_dict, calls_made) so the caller can attribute
    the API cost in its per-org breakdown (internal endpoint bypasses the
    public rate limiter).
    """
    total = len(vc_masters)
    if total == 0:
        return ({
            "vc_total": 0, "vc_preprovisioned": 0, "vc_runtime_elected": 0,
            "vc_check_errors": 0, "vc_skipped_disconnected": 0,
            "preprov_pct": 100,
            "non_preprov_vcs": [], "errored_vcs": [],
        }, 0)

    vcs_to_check = [v for v in vc_masters if v.get("status") == "connected"]
    skipped_disconnected = total - len(vcs_to_check)

    if not vcs_to_check:
        return ({
            "vc_total": total, "vc_preprovisioned": 0, "vc_runtime_elected": 0,
            "vc_check_errors": 0, "vc_skipped_disconnected": skipped_disconnected,
            "preprov_pct": 100,
            "non_preprov_vcs": [], "errored_vcs": [],
        }, 0)

    # Fresh unauthenticated session — internal endpoint trusts source IP.
    if not requests:
        raise RuntimeError("requests not available")
    internal_session = requests.Session()

    check_results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {
            ex.submit(_check_vc_preprov_internal, internal_session,
                       vc.get("vc_mac"), base_url): i
            for i, vc in enumerate(vcs_to_check)
        }
        for fut in as_completed(futs):
            idx = futs[fut]
            try:
                check_results[idx] = fut.result()
            except Exception as e:
                check_results[idx] = {"status": None,
                                       "error": f"future exception: {str(e)[:120]}"}

    preprov = 0
    runtime_elected = 0
    errors = 0
    non_preprov_vcs = []
    errored_vcs = []
    for i, vc in enumerate(vcs_to_check):
        result = check_results.get(i) or {"status": None, "error": "no result"}
        status = result.get("status")
        if status is True:
            preprov += 1
        elif status is False:
            runtime_elected += 1
            non_preprov_vcs.append({
                "name": vc.get("name", "(unnamed)"),
                "vc_mac": vc.get("vc_mac", ""),
                "site_id": vc.get("site_id", ""),
                "member_count": vc.get("members", 0),
                "model": vc.get("model", ""),
                # Internal endpoint doesn't expose this — empty string keeps
                # the dict shape consistent with the public path's output.
                "config_type": result.get("config_type", ""),
            })
        else:
            errors += 1
            errored_vcs.append({
                "name": vc.get("name", "(unnamed)"),
                "vc_mac": vc.get("vc_mac", ""),
                "site_id": vc.get("site_id", ""),
                "model": vc.get("model", ""),
                "error": result.get("error", "unknown"),
            })

    determinable = preprov + runtime_elected
    # Floor, not round: 464/465 must not display as 100%.
    pct = (preprov * 100 // determinable) if determinable else 100

    return ({
        "vc_total": total,
        "vc_preprovisioned": preprov,
        "vc_runtime_elected": runtime_elected,
        "vc_check_errors": errors,
        "vc_skipped_disconnected": skipped_disconnected,
        "preprov_pct": pct,
        "non_preprov_vcs": non_preprov_vcs,
        "errored_vcs": errored_vcs,
    }, len(vcs_to_check))


def analyze_port_usages(port_usages):
    """Analyze port profiles for BPDU guard and storm control."""
    results = {"total_access": 0, "bpdu_pass": 0, "storm_pass": 0, "profiles": []}
    if not port_usages:
        return results
    for name, cfg in port_usages.items():
        mode = cfg.get("mode", "access")
        if mode == "dynamic":
            continue
        if mode != "access":
            continue
        results["total_access"] += 1
        stp_edge = cfg.get("stp_edge", False)
        sc = cfg.get("storm_control", {})
        has_storm = bool(sc) if isinstance(sc, dict) else False
        if stp_edge:
            results["bpdu_pass"] += 1
        if has_storm:
            results["storm_pass"] += 1
        results["profiles"].append({
            "name": name, "stp_edge": stp_edge, "storm_control": has_storm,
        })
    return results


# ── Silence signals (tickets, Marvis engagement, webhooks) ───────────────
#
# A customer is "silently suffering" when:
#   - they have measurable problems (composite score < threshold), AND
#   - they are not engaging through normal channels.
#
# Engagement is multi-dimensional. Here we measure three independent
# dimensions and combine them into a single silence_score (0.0 fully
# engaged → 1.0 fully silent). The composite_score is unchanged — the
# silence_score is a separate axis that operators filter/sort on.
#
# Each fetcher is defensive: any failure returns a dict with the field
# name explaining what happened, and the silence scoring code treats
# missing values as "unknown" rather than "silent."

SILENCE_TICKET_WINDOW_DAYS = 30   # default look-back for ticket activity
SILENCE_MARVIS_WINDOW_DAYS = 30   # default look-back for Marvis suggestion engagement
SILENCE_TICKET_QUIET_THRESHOLD = 0   # tickets ≤ this in window = "no engagement via support"


def fetch_org_tickets(session, base_url, org_id, days=SILENCE_TICKET_WINDOW_DAYS):
    """Fetch support tickets for an org over a time window.

    Endpoint: /api/v1/orgs/{org_id}/tickets?start=X&end=Y
    Returns a bare JSON array (not a search envelope). Field shape per
    confirmed sample: id, case_number, org_id, created_at (epoch sec),
    updated_at (epoch sec), subject, type, status, requester,
    requester_email, msp_id.

    Returns:
      {"total": N, "open": N, "closed": N, "top_subjects": [...],
       "latest_ticket_time": epoch_sec | None, "error": str | None}

    On error returns {"error": "<reason>", "total": None, ...} so the
    silence scorer can treat tickets as unknown rather than zero.
    """
    end = int(time.time())
    start = end - (days * 86400)
    try:
        data = api_get(session, base_url,
                       f"/api/v1/orgs/{org_id}/tickets",
                       params={"start": start, "end": end})
    except Exception as e:
        return {"error": str(e), "total": None, "open": None, "closed": None,
                "top_subjects": [], "latest_ticket_time": None}

    if not isinstance(data, list):
        # Defensive: if the API ever changes to envelope-style, try .results
        data = (data or {}).get("results", []) if isinstance(data, dict) else []

    # MSP-scope guard: the endpoint may return all tickets across an MSP
    # umbrella, not just for the requested org_id. Filter client-side to
    # the org we actually asked about. If org_id field is missing on a
    # ticket, include it (defensive — better to count than to drop).
    data = [t for t in data if not isinstance(t, dict)
            or t.get("org_id") in (org_id, None, "")]

    # Status normalization. Confirmed seen: "closed". Reasonable assumption:
    # any status containing "open" / "pending" / "progress" / "wait" is open;
    # "closed" / "resolved" is closed; anything else falls back to "open"
    # (conservative — better to undercount silence than to overcount).
    # We also derive a 7d count from the same response (tickets with
    # created_at within the last 7 days) to surface alongside the 30d count
    # in the dashboard. No extra API call — pure client-side filter.
    seven_d_cutoff = end - (7 * 86400)
    open_count = 0
    closed_count = 0
    total_7d = 0
    open_7d = 0
    subjects = []
    latest = None
    for t in data:
        if not isinstance(t, dict):
            continue
        status = (t.get("status") or "").lower()
        is_closed = status in ("closed", "resolved")
        if is_closed:
            closed_count += 1
        else:
            open_count += 1
        subj = t.get("subject")
        if subj:
            subjects.append(subj)
        ct = t.get("created_at")
        if isinstance(ct, (int, float)):
            if latest is None or ct > latest:
                latest = ct
            if ct >= seven_d_cutoff:
                total_7d += 1
                if not is_closed:
                    open_7d += 1

    return {
        "total": open_count + closed_count,
        "open": open_count,
        "closed": closed_count,
        "total_7d": total_7d,
        "open_7d": open_7d,
        "top_subjects": subjects[:5],
        "latest_ticket_time": latest,
        "window_days": days,
        "error": None,
    }


def fetch_marvis_engagement(session, base_url, org_id, days=SILENCE_MARVIS_WINDOW_DAYS):
    """Fetch individual Marvis suggestions and compute engagement %.

    Endpoint: /api/v1/labs/orgs/{org_id}/suggestions?start=X&end=Y&page=1
              &limit=1000&query=get_suggestion&resolve_wcid=true

    Note: shares the URL path with get_marvis_actions() but uses a
    different `query` parameter (get_suggestion) that returns individual
    suggestion records with a status field, vs the aggregated
    group_by_category_symptom query used elsewhere.

    Status semantics:
      open       → not acted on (silence)
      validated  → operator explicitly confirmed it. Excluded from
                   engagement: in practice few orgs use this state.
      resolved   → suggestion closed out. Used as the engagement signal
                   even though it includes some auto-resolves where
                   Marvis cleared the issue on its own.

    engagement_pct = resolved / total
    Only meaningful if total >= a small floor — orgs with 0-2 suggestions
    don't really tell us anything about engagement.

    Returns:
      {"total": N, "open": N, "validated": N, "resolved": N, "other": N,
       "engagement_pct": float | None, "error": str | None,
       "window_days": int}
    """
    end = int(time.time())
    start = end - (days * 86400)
    try:
        data = api_get(session, base_url,
                       f"/api/v1/labs/orgs/{org_id}/suggestions",
                       params={"start": start, "end": end,
                               "page": 1, "limit": 1000,
                               "query": "get_suggestion",
                               "resolve_wcid": "true"})
    except Exception as e:
        return {"error": str(e), "total": None, "open": None, "validated": None,
                "resolved": None, "other": None, "engagement_pct": None,
                "window_days": days}

    # Response shape varies: some samples show {results: [...], total: N},
    # live endpoint returns {data: [...]}. Accept either; prefer data.
    if isinstance(data, dict):
        results = data.get("data") or data.get("results") or []
    elif isinstance(data, list):
        results = data
    else:
        results = []
    # MSP-scope guard: filter client-side in case the endpoint returns
    # suggestions for orgs other than the requested one.
    results = [s for s in results if not isinstance(s, dict)
               or s.get("org_id") in (org_id, None, "")]
    counts = {"open": 0, "validated": 0, "resolved": 0, "other": 0}
    ignored = 0
    for s in results:
        if not isinstance(s, dict):
            continue
        # Drop ignored symptoms (sw_offline) so they don't count toward
        # engagement. Record field name for the symptom isn't pinned down
        # across API versions, so check the plausible keys.
        sym = next((s.get(k) for k in ("symptom", "type", "name")
                    if isinstance(s.get(k), str)), "")
        if sym.lower() in MARVIS_IGNORED_SYMPTOMS:
            ignored += 1
            continue
        st = (s.get("status") or "").lower()
        if st in counts:
            counts[st] += 1
        else:
            counts["other"] += 1

    total = sum(counts.values())
    # Engagement % only meaningful when there's something to engage with.
    # Only `resolved` counts as engagement — that's the suggestion being
    # closed out (either by operator action or because Marvis detected
    # the underlying issue cleared). Includes some auto-resolved noise
    # where the world fixed itself, but in practice most resolved cases
    # in our data correspond to real operator engagement.
    if total >= 3:
        touched = counts["resolved"]
        engagement_pct = round((touched / total) * 100, 1)
    else:
        engagement_pct = None

    return {
        "total": total,
        "open": counts["open"],
        "validated": counts["validated"],
        "resolved": counts["resolved"],
        "other": counts["other"],
        "engagement_pct": engagement_pct,
        "ignored_symptoms": ignored,   # sw_offline records dropped
        "window_days": days,
        "error": None,
    }


def fetch_org_webhooks(session, base_url, org_id):
    """Fetch webhook configurations for an org.

    Endpoint: /api/v1/orgs/{org_id}/webhooks
    Returns a bare JSON array. Field shape per confirmed sample: name,
    type, url, enabled (bool), topics (list), id, ...

    Engagement signal: any enabled webhook = somebody set up notifications
    = there's a destination for alerts. No webhooks = no notifications
    going anywhere = no automated awareness path.

    Returns:
      {"total": N, "enabled": N, "topics_covered": [list], "error": str | None}
    """
    try:
        data = api_get(session, base_url, f"/api/v1/orgs/{org_id}/webhooks")
    except Exception as e:
        return {"error": str(e), "total": None, "enabled": None,
                "topics_covered": []}

    if not isinstance(data, list):
        data = (data or {}).get("results", []) if isinstance(data, dict) else []

    # MSP-scope guard: filter client-side in case endpoint returns
    # MSP-wide webhooks rather than org-scoped.
    data = [w for w in data if not isinstance(w, dict)
            or w.get("org_id") in (org_id, None, "")]

    enabled_count = 0
    all_topics = set()
    for w in data:
        if not isinstance(w, dict):
            continue
        if w.get("enabled"):
            enabled_count += 1
            for t in (w.get("topics") or []):
                if isinstance(t, str):
                    all_topics.add(t)

    return {
        "total": len(data),
        "enabled": enabled_count,
        "topics_covered": sorted(all_topics),
        "error": None,
    }


def check_switch_connection_continuity(session, base_url, site_id, device_mac,
                                          window_days=7):
    """Check if a switch was connected for the entire pre-window.

    Used to filter out drift false positives. If a switch came online
    during or after the pre-window started, its pre-commit SLE baseline
    is unreliable — the SLE classifier may fire post-commit simply
    because there's now data to evaluate, not because the commit caused
    regression.

    Endpoint: /api/v1/sites/{site_id}/stats/devices/{device_mac}
    Field semantics (from Mist docs + observation):
      - uptime: seconds since last boot
      - last_seen: epoch seconds of last contact
      - created_time: epoch seconds when device was claimed/onboarded

    Decision rule: switch is "connection-unreliable" if EITHER
      - uptime < window_days × 86400 (rebooted inside the window), OR
      - created_time > (now - window_days × 86400) (newly onboarded)

    Returns:
      {"reliable": bool, "reason": str | None, "uptime_days": float | None,
       "age_days": float | None, "error": str | None}

    On error: returns {"reliable": True, "error": "..."} — defaults to
    reliable so a transient API failure doesn't silently suppress real
    drift findings.
    """
    try:
        data = api_get(session, base_url,
                       f"/api/v1/sites/{site_id}/stats/devices/{device_mac}")
    except Exception as e:
        return {"reliable": True, "reason": None, "uptime_days": None,
                "age_days": None, "error": str(e)}

    if not isinstance(data, dict):
        return {"reliable": True, "reason": None, "uptime_days": None,
                "age_days": None, "error": "unexpected response shape"}

    now = int(time.time())
    window_seconds = window_days * 86400

    uptime = data.get("uptime")
    created_time = data.get("created_time")

    uptime_days = (uptime / 86400.0) if isinstance(uptime, (int, float)) else None
    age_days = ((now - created_time) / 86400.0
                if isinstance(created_time, (int, float)) else None)

    # Reboot during window?
    if isinstance(uptime, (int, float)) and uptime < window_seconds:
        return {
            "reliable": False,
            "reason": f"switch booted {uptime_days:.1f}d ago "
                      f"(inside {window_days}d window)",
            "uptime_days": uptime_days,
            "age_days": age_days,
            "error": None,
        }

    # Newly onboarded during window?
    if isinstance(created_time, (int, float)) and age_days < window_days:
        return {
            "reliable": False,
            "reason": f"switch onboarded {age_days:.1f}d ago "
                      f"(inside {window_days}d window)",
            "uptime_days": uptime_days,
            "age_days": age_days,
            "error": None,
        }

    return {"reliable": True, "reason": None, "uptime_days": uptime_days,
            "age_days": age_days, "error": None}


def filter_drift_for_connection_continuity(session, base_url, drift_report,
                                             window_days=7):
    """Post-process drift_report to exclude switches with unreliable
    pre-window baselines (recently rebooted or newly onboarded).

    Mutates the report in place. For each switch with SLE impact, fetches
    device stats and clears `sle_correlations` if the switch came online
    inside the window. Tracks excluded switches in a new
    `connection_unreliable_switches` attribute on the report.

    API cost: 1 call per drifted-with-SLE-impact switch. Typical org
    has 5-30 such switches even when "Critical" severity, so cost is
    bounded — usually 5-30 extra calls per org.

    Returns: (excluded_count, excluded_details_list)
    """
    excluded = []
    if drift_report is None or not drift_report.switches:
        return 0, excluded

    # Only check switches that actually have SLE impact (the ones whose
    # status would change). Switches without SLE impact aren't affected
    # by the false-positive concern.
    candidates = [s for s in drift_report.switches if s.has_sle_impact]
    if not candidates:
        return 0, excluded

    for sw in candidates:
        if not sw.site_id or not sw.mac:
            continue   # can't check without both
        check = check_switch_connection_continuity(
            session, base_url, sw.site_id, sw.mac, window_days=window_days
        )
        if not check["reliable"]:
            # Suppress this switch's SLE correlations from drift counts,
            # but keep the SwitchDrift object in the report so it still
            # shows up as "had a commit" (just without misleading SLE
            # impact attribution).
            sw.sle_correlations = []
            excluded.append({
                "mac": sw.mac,
                "name": sw.name or sw.mac,
                "site_name": sw.site_name,
                "reason": check["reason"],
                "uptime_days": check["uptime_days"],
                "age_days": check["age_days"],
            })

    # Stash on the report so downstream code can surface the exclusions.
    # Using setattr because OrgDriftReport is a dataclass — adding a new
    # field would require modifying drift_detector.py.
    drift_report.connection_unreliable_switches = excluded
    return len(excluded), excluded


def compute_silence_score(tickets, marvis_engagement, webhooks):
    """Combine the engagement signals into a single silence_score.

    Higher = more silent. Range 0.0 (fully engaged on all channels) →
    1.0 (no signal of engagement on any channel).

    Weights:
      - Tickets    0.70  (strongest signal: explicit raised hand)
      - Webhooks   0.30  (absence suggests no automated alert pipeline)

    Marvis engagement is fetched and stored on the result dict for
    drill-down visibility, but no longer contributes to silence scoring —
    auto-resolved noise made it too unreliable as an engagement signal.
    The `marvis_engagement` parameter is accepted for backwards
    compatibility and ignored.

    Each signal can be:
      - "silent"  → contributes its full weight to silence_score
      - "engaged" → contributes 0
      - "unknown" → contributes its weight × 0.5 (neither penalty nor reward)
                   so an org we couldn't measure isn't unfairly flagged
                   but isn't given a free pass either.

    Returns: {"score": 0.0..1.0, "tier": "silent" | "quiet" | "vocal" | "unknown",
              "components": {"tickets": str, "webhooks": str}}
    """
    components = {}
    score = 0.0

    # Tickets — silent if 0 in window, engaged if > 0, unknown if error
    if tickets.get("error"):
        components["tickets"] = "unknown"
        score += 0.70 * 0.5
    elif (tickets.get("total") or 0) == 0:
        components["tickets"] = "silent"
        score += 0.70
    else:
        components["tickets"] = "engaged"

    # Webhooks — silent if 0 enabled, engaged if any enabled, unknown if error
    if webhooks.get("error"):
        components["webhooks"] = "unknown"
        score += 0.30 * 0.5
    elif (webhooks.get("enabled") or 0) == 0:
        components["webhooks"] = "silent"
        score += 0.30
    else:
        components["webhooks"] = "engaged"

    score = round(min(score, 1.0), 2)

    # Tier classification — used for the dashboard badge
    all_unknown = all(v == "unknown" for v in components.values())
    if all_unknown:
        tier = "unknown"
    elif score >= 0.65:
        tier = "silent"
    elif score >= 0.35:
        tier = "quiet"
    else:
        tier = "vocal"

    return {"score": score, "tier": tier, "components": components}


# Marvis Action symptoms ignored everywhere — the Marvis signal score, the
# symptom histogram, and the engagement %. `sw_offline` duplicates the Events
# signal's SW_DISCONNECTED (sev 5); counting it anywhere double-penalizes one
# incident or skews engagement toward a symptom we deliberately don't score.
MARVIS_IGNORED_SYMPTOMS = {"sw_offline"}


def analyze_marvis_actions(actions_data):
    """Extract wired-category symptom counts from the grouped Marvis Actions response.

    Rewritten for the 5-signal wired-focused watchdog: filter to
    categories `switch` and `layer_1` only (ap/connectivity/gateway
    categories dropped). Since Config Hygiene and cross-domain signals
    were also removed, the detail-data enrichment path (CONFIG_SYMPTOMS,
    self_drivable, ap_disconnect_with_switch) is gone too — we just
    need a wired action count and a symptom histogram.

    Excluded symptoms (double-counting guard):
      - `sw_offline` — switch offline state. Already captured in the Events
        signal via SW_DISCONNECTED (sev 5). Including here would penalize
        the same incident in two different signals.

    Input shape (from group_by_category_symptom):
    {
      "data": {
        "layer_1": {"bad_cable": {"interface": 12, "ap": 3}},
        "switch":  {"negotiation_incomplete": {"interface": 2},
                    "sw_offline": {"switch": 4}, ...},   # sw_offline skipped
        "ap":      {...},            # filtered out
        "connectivity": {...},       # filtered out
        "gateway": {...},            # filtered out
        "total": 26                  # includes all categories, not used
      }
    }

    For layer_1 symptoms the scope dict may include "ap" counts (e.g.
    bad_cable affecting an AP's uplink). These are kept because the
    symptom *is* a wired-infrastructure problem — the AP is just the
    device that surfaced it. Layer-1 cable issues are wired.
    """
    # Categories that count toward the wired Marvis score
    WIRED_CATEGORIES = {"switch", "layer_1"}
    # Symptoms excluded to avoid double-counting with other signals
    EXCLUDED_SYMPTOMS = MARVIS_IGNORED_SYMPTOMS

    data = actions_data.get("data", {}) or {}
    symptoms = defaultdict(int)
    wired_total = 0
    excluded_total = 0  # tracked for operator visibility in the report

    for category, sym_dict in data.items():
        if category not in WIRED_CATEGORIES:
            continue
        if not isinstance(sym_dict, dict):
            continue
        for symptom, scope_dict in sym_dict.items():
            if not isinstance(scope_dict, dict):
                continue
            sym_count = sum(v for v in scope_dict.values() if isinstance(v, (int, float)))
            if symptom in EXCLUDED_SYMPTOMS:
                excluded_total += sym_count
                continue
            symptoms[symptom] += sym_count
            wired_total += sym_count

    return {
        "count": wired_total,           # total wired Marvis actions (post-filter)
        "symptoms": dict(symptoms),     # {symptom_name: count} for drill-down
        "excluded_count": excluded_total,  # count of symptoms excluded (sw_offline)
    }


def extract_event_counts(event_data):
    """Extract event type → count map from the /events/count response.

    Real response shape (verified against production data):
        {"results": [{"type": "SW_PORT_UP", "count": 28488}, ...],
         "distinct": "type", "total": 123456, "start": ..., "end": ...}

    Earlier code here parsed `distinct.type[].value` which never existed in
    any response — a latent bug that masqueraded as zero-valued data because
    the old Stability signal silently tolerated all-zeros. Now that Events
    depends on real counts, this parser had to actually work.
    """
    counts = {}
    if not isinstance(event_data, dict):
        return counts
    results = event_data.get("results") or []
    if not isinstance(results, list):
        return counts
    for entry in results:
        if not isinstance(entry, dict):
            continue
        etype = entry.get("type")
        cnt = entry.get("count")
        if etype and isinstance(cnt, (int, float)):
            counts[etype] = int(cnt)
    return counts


def fetch_site_sle_detail(session, base_url, site_id, metric, start, end,
                            interval=3600):
    """
    Fetch per-site, per-metric SLE summary-trend including classifier breakdown.

    Endpoint: /api/v1/sites/{site_id}/sle/site/{site_id}/metric/{metric}/summary-trend

    Returns the raw response dict — caller is responsible for parsing the
    `samples` and `classifiers` blocks. Used to drill down on degraded
    (site, metric) pairs surfaced by analyze_wired_sle.

    interval=3600 (hourly buckets) matches the org-wide rollup window.
    """
    return api_get(session, base_url,
                   f"/api/v1/sites/{site_id}/sle/site/{site_id}"
                   f"/metric/{metric}/summary-trend",
                   {"start": start, "end": end, "interval": interval},
                   timeout=45)


def _summarize_site_sle_detail(detail_response, metric):
    """
    Reduce a summary-trend response into the fields the report needs:
      - top_classifier:    name of the classifier with the most degraded
                            user-minutes across the window
      - top_classifier_degraded:  total degraded user-minutes for that classifier
      - all_classifiers:   full {name: total_degraded} for inspection
      - rollup_value:      avg of the value series (matches the org rollup)

    Skips classifiers with zero degraded across the whole window since
    they're not contributing to the score drop.
    """
    inner = (detail_response.get("data")
             if isinstance(detail_response.get("data"), dict)
             else detail_response)
    if not isinstance(inner, dict):
        return None

    sle_block = inner.get("sle") or {}
    samples = sle_block.get("samples") or {}
    values = [v for v in (samples.get("value") or []) if isinstance(v, (int, float))]
    rollup_value = (sum(values) / len(values)) if values else None

    classifiers = inner.get("classifiers") or []
    if not isinstance(classifiers, list):
        classifiers = []

    cls_totals = {}
    for c in classifiers:
        if not isinstance(c, dict):
            continue
        name = c.get("name")
        cs = c.get("samples") or {}
        deg = cs.get("degraded") or []
        total = sum(v for v in deg if isinstance(v, (int, float)))
        if total > 0 and name:
            cls_totals[name] = total

    if not cls_totals:
        return {
            "metric": metric,
            "rollup_value": rollup_value,
            "top_classifier": None,
            "top_classifier_degraded": 0,
            "all_classifiers": {},
        }

    top_name = max(cls_totals, key=cls_totals.get)
    return {
        "metric": metric,
        "rollup_value": rollup_value,
        "top_classifier": top_name,
        "top_classifier_degraded": cls_totals[top_name],
        "all_classifiers": cls_totals,
    }


# Site-level SLE drill-down names. The org rollup (/insights/sites-sle)
# reports current metric names, but some sites' drill-down API only serves
# the legacy name (verified on gc4: site "supported" list had switch-stc and
# switch-bandwidth but not the -v4/-v2 variants). On a 404 for the current
# name we retry once with the legacy name. The legacy series only supplies
# the classifier breakdown — the displayed value is still the rollup value.
SLE_DRILLDOWN_FALLBACK = {
    "switch-stc-v4":       "switch-stc",
    "switch-bandwidth-v2": "switch-bandwidth",
}


def _http_status(exc):
    resp = getattr(exc, "response", None)
    return getattr(resp, "status_code", None)


def enrich_with_site_drilldown(session, base_url, sle_analysis,
                                 max_workers=4, max_pairs=30):
    """
    For each (site, metric) pair where the rollup value < 1.0, fetch the
    site-level summary-trend and extract the top classifier driving the
    degradation. Returns a list of enriched finding dicts to attach to
    the result for HTML rendering.

    Cost: one API call per degraded pair. Concurrency-controlled and capped
    at max_pairs (30 by default) to keep pathologically broken orgs from
    making thousands of calls. Pairs beyond max_pairs are silently dropped.

    Caller passes the analyze_wired_sle output; reads degraded_pairs +
    window_start/end to build the queries.
    """
    if not sle_analysis:
        return []
    pairs = sle_analysis.get("degraded_pairs") or []
    if not pairs:
        return []
    start = sle_analysis.get("window_start")
    end = sle_analysis.get("window_end")
    if not start or not end:
        return []

    # Cap at max_pairs to keep API cost bounded — sort by lowest rollup first
    # so we keep the WORST pairs, not arbitrary ones
    pairs = sorted(pairs, key=lambda p: p["value"])[:max_pairs]

    findings = []

    def _one(pair):
        metric = pair["metric"]
        base = {"site_id": pair["site_id"], "metric": metric,
                "site_value": pair["value"]}   # rollup value that triggered drill
        candidates = [metric] + ([SLE_DRILLDOWN_FALLBACK[metric]]
                                 if metric in SLE_DRILLDOWN_FALLBACK else [])
        last_exc = None
        for name in candidates:
            try:
                resp = fetch_site_sle_detail(session, base_url, pair["site_id"],
                                             name, start, end)
            except Exception as e:
                last_exc = e
                if _http_status(e) == 404:
                    continue          # try the legacy name, if any
                break                 # non-404: don't retry
            summary = _summarize_site_sle_detail(resp, metric)
            if not summary:
                return None
            summary.update(base)
            if name != metric:
                summary["drilldown_metric"] = name   # served via legacy name
            return summary

        status = _http_status(last_exc)
        # Full URL to the job log — the sidebar only shows a short reason.
        print(f"\n      drill-down {status or 'error'}: site={pair['site_id']} "
              f"metric={'/'.join(candidates)} :: {last_exc}", flush=True)
        if status == 404:
            # Not a failure: this site's SLE API has no series for the metric
            # under any known name. Surface as unavailable, not as an error.
            return dict(base, unavailable=True)
        return dict(base, error=f"HTTP {status}" if status
                    else type(last_exc).__name__)

    with ThreadPoolExecutor(max_workers=max_workers) as exe:
        futures = [exe.submit(_one, p) for p in pairs]
        for fut in as_completed(futures):
            r = fut.result()
            if r:
                findings.append(r)

    # Sort findings by lowest site_value (worst sites first)
    findings.sort(key=lambda f: f.get("site_value", 1.0))
    return findings


def analyze_wired_sle(wired_sle_data):
    """Compute org-level wired SLE metrics from per-site data.

    Included metrics (4 total):
      - switch-health-v2      — overall switch health composite
      - switch-throughput     — uplink throughput headroom
      - switch-stc-v4         — successful-connect (v4, current)
      - switch-bandwidth-v2   — bandwidth utilization (v2, current)

    The legacy `switch-stc` and `switch-bandwidth` variants are intentionally
    excluded — they're superseded by the v4/v2 versions for orgs whose
    firmware emits both, and double-counting an org's STC or bandwidth
    health would skew the blended score.

    A cell is "degraded" when its value < SLE_DEGRADED_THRESHOLD (0.90).
    Trivial dips (0.99, 0.95) count as healthy — only meaningful degradations
    contribute to the degraded-cell count.

    Returns a `degraded_pairs` list — every (site_id, metric, value) where
    value < SLE_DEGRADED_THRESHOLD — for the drill-down step to fetch
    per-metric site detail.
    """
    included = {"switch-health-v2", "switch-throughput",
                "switch-stc-v4", "switch-bandwidth-v2"}

    # Real API response uses "results"; older responses used "data".
    # get_wired_sle returns both for compat.
    results = wired_sle_data.get("results") or wired_sle_data.get("data") or []
    if not results:
        return None

    # Per-metric raw sums + per-(site, metric) degraded list
    metric_sums = defaultdict(float)
    metric_counts = defaultdict(int)
    degraded_pairs = []  # [{site_id, metric, value}, ...] for drill-down
    # Per-site count of `included` metric cells reported. Used by both the
    # cell-fraction denominator (sum across sites) and by the dashboard JS
    # SLE-exclusion recompute (which needs to know how many cells to remove
    # from the denominator when a site is excluded).
    per_site_cells = {}  # {site_id: int}
    sites_with_data = 0
    total_switches = 0
    total_clients = 0

    for site in results:
        site_id = site.get("site_id")
        # Skip sites that only have site_id (no SLE data — no active switches)
        site_metrics = {k: v for k, v in site.items()
                        if k != "site_id" and k not in ("num_switches", "num_clients")}
        if not site_metrics:
            continue
        sites_with_data += 1
        total_switches += site.get("num_switches", 0) or 0
        total_clients += site.get("num_clients", 0) or 0

        # Track how many `included` metric cells this site contributes.
        # Used both for the cell-fraction denominator below AND emitted to
        # the dashboard JS so the SLE-exclusion recompute math is accurate
        # when a user excludes a site that contributed fewer than 4 cells.
        site_cells = 0
        for metric, value in site_metrics.items():
            if metric in included and isinstance(value, (int, float)):
                metric_sums[metric] += value
                metric_counts[metric] += 1
                site_cells += 1
                # Flag for drill-down: anything below SLE_DEGRADED_THRESHOLD.
                if value < SLE_DEGRADED_THRESHOLD and site_id:
                    degraded_pairs.append({
                        "site_id": site_id,
                        "metric": metric,
                        "value": value,
                    })
        if site_id:
            per_site_cells[site_id] = site_cells

    if not metric_sums:
        return None

    metric_avgs = {}
    for metric, total in metric_sums.items():
        if metric_counts[metric] > 0:
            metric_avgs[metric] = total / metric_counts[metric]

    if not metric_avgs:
        return None

    # Cell-fraction model: each REPORTED (site, metric) is a cell. A cell
    # is degraded when its value < 1.0. score = healthy_cells / total_cells.
    # Previously total_cells assumed sites_with_data × 4, but that silently
    # counted MISSING metrics as healthy — a one-site org reporting only 3
    # of 4 metrics had its score inflated by the 4th "missing = 1.0" cell.
    # Now we sum the actual reported counts so missing metrics don't tilt
    # the score in either direction.
    total_cells = sum(metric_counts.values())
    degraded_cells = len(degraded_pairs)
    healthy_cells = max(0, total_cells - degraded_cells)
    score_pct = (healthy_cells / total_cells * 100) if total_cells else 0

    # Old averaging method (kept for the "what would the average have said"
    # diagnostic — surfaced nowhere in the score itself).
    overall_avg = sum(metric_avgs.values()) / len(metric_avgs)

    return {
        "score_pct": round(score_pct, 1),
        "score_pct_avg": round(overall_avg * 100, 1),  # diagnostic only
        "total_cells": total_cells,
        "degraded_cells": degraded_cells,
        "metrics": {k: round(v * 100, 1) for k, v in metric_avgs.items()},
        # Per-metric reporting count — how many sites included that metric
        # in their SLE response. Used by the sidebar drill-down to display
        # the metric with a "(sparse)" caveat when reported by <5% of sites.
        "metric_counts": dict(metric_counts),
        # Per-site cell count — how many `included` metrics each site
        # reported. Used by the dashboard's SLE-exclusion recompute to
        # subtract the exact number of cells a site contributed.
        "per_site_cells": per_site_cells,
        "sites_with_data": sites_with_data,
        "total_sites": len(results),
        "total_switches": total_switches,
        "total_clients": total_clients,
        "degraded_pairs": degraded_pairs,
        "window_start": wired_sle_data.get("window_start"),
        "window_end": wired_sle_data.get("window_end"),
    }


# ── Scoring functions ────────────────────────────────────────────────────────

def score_sle(wired_sle_analysis=None):
    """Signal 1: Wired SLE (20% weight) — degraded-cell-fraction model.

    The score reflects the fraction of (site, metric) cells that are healthy.
    Each site has 4 metric slots (switch-health-v2, switch-throughput,
    switch-stc-v4, switch-bandwidth-v2). Total cells = sites_with_data × 4.

    A cell is "degraded" when its value is < 1.0 (any dip below perfect).
    Each degraded cell carries equal weight regardless of how slightly it's
    degraded — a 0.99 cell counts the same as a 0.50 cell.

    Score = (healthy_cells / total_cells) × 100

    Worked example: 200 sites × 4 metrics = 800 cells. 50 degraded.
    Score = (750 / 800) × 100 = 93.75.

    Replaces the prior averaging logic, which produced near-perfect scores
    when a small fraction of sites were degraded across many sites because
    averaging the metric value across all sites washed out the signal.

    Returns 75 (neutral) when no SLE data is available.
    """
    if not wired_sle_analysis:
        return 75
    sites_with_data = wired_sle_analysis.get("sites_with_data") or 0
    if sites_with_data == 0:
        return 75
    degraded_pairs = wired_sle_analysis.get("degraded_pairs") or []
    # Prefer the analysis-computed total_cells (sum of reported metrics
    # across sites) over recomputing as sites × 4 — the latter would
    # silently count missing metrics as healthy cells.
    total_cells = wired_sle_analysis.get("total_cells") or 0
    if total_cells == 0:
        return 75
    degraded_cells = len(degraded_pairs)
    healthy_cells = max(0, total_cells - degraded_cells)
    score = (healthy_cells / total_cells) * 100
    return round(score, 1)


def _curve_linear(ppsd):
    """Piecewise 0-100 curve for the LINEAR points-per-site-per-day input.
    A handful of severity-4 events lands ~70-90; chatty event types collapse
    rapidly past 30 ppsd."""
    if ppsd == 0:
        return 100
    if ppsd <= 1:
        return round(100 - ppsd * 10)
    if ppsd <= 5:
        return round(90 - (ppsd - 1) * 5)
    if ppsd <= 15:
        return round(70 - (ppsd - 5) * 2)
    if ppsd <= 30:
        return round(50 - (ppsd - 15) * 1.33)
    return max(0, round(30 - (ppsd - 30) * 0.5))


def _curve_log(ppsd):
    """Piecewise 0-100 curve for the LOG-SCALED points-per-site-per-day input.

    Recalibrated for the exponential EVENT_SEVERITY_WEIGHT scheme (sev 5=30,
    sev 4=16, etc). Under this scheme typical real orgs produce log-ppsd
    values 4-6× larger than under the old linear {1,2,3,4,5} weights, so
    the bands here are stretched proportionally.

    Single-event-type calibration targets (10 sites, 7d):
      - 5 SW_DISCONNECTED (sev 5):      raw ≈ 23, ppsd ≈ 0.33  → score ~85
      - 50 SW_DISCONNECTED:              raw ≈ 51, ppsd ≈ 0.73  → score ~60
      - 500 SW_DISCONNECTED:             raw ≈ 81, ppsd ≈ 1.16  → score ~40
      - 100 LACPD_TIMEOUT (sev 4):       raw ≈ 32, ppsd ≈ 0.46  → score ~75
      - 5,000 LACPD_TIMEOUT:             raw ≈ 59, ppsd ≈ 0.84  → score ~55
      - 10,000+ LACPD_TIMEOUT (capped):  raw ≈ 64, ppsd ≈ 0.91  → score ~50
      - 1000 STP_TOPO_CHANGED (sev 2 cap): raw ≈ 9, ppsd ≈ 0.13 → score ~93

    Multi-issue org calibration (50 sites, 7d):
      - clean:                          score 100
      - rough (50 disc + 200 LACP):     score ~75
      - on fire (500 disc + 1000 BGP):  score ~30
      - multi-issue (5 problem types):  score ~10
      - catastrophic (3 sev-5 piled up): score 0-10
    """
    if ppsd == 0:
        return 100
    if ppsd <= 0.15:
        return round(100 - ppsd * 50)        # 100 -> 92.5
    if ppsd <= 0.40:
        return round(92 - (ppsd - 0.15) * 70) # 92  -> 75
    if ppsd <= 0.80:
        return round(75 - (ppsd - 0.40) * 50) # 75  -> 55
    if ppsd <= 1.50:
        return round(55 - (ppsd - 0.80) * 35) # 55  -> 30
    if ppsd <= 3.00:
        return round(30 - (ppsd - 1.50) * 13) # 30  -> 10
    return max(0, round(10 - (ppsd - 3.00) * 3))


def _score_events_one_method(counts_map, num_sites, label):
    """Score a single {event_type: count_or_weighted_count} map.

    Used by score_events for each of the three methods. counts_map values can
    be int (raw counts) or float (weighted counts with role multiplier already
    applied per-event for method C).

    Returns the same shape as the original score_events: top_events,
    score_linear, score_log, raw_points_*, ppsd_*, etc., plus a `label` field
    so the caller can identify which method this came from.
    """
    sites = max(num_sites, 1)
    contributions = []
    raw_linear = 0.0
    raw_log = 0.0
    unmatched = 0

    for event_type, count in (counts_map or {}).items():
        tier = EVENT_SEVERITY.get(event_type)
        if tier is None:
            unmatched += 1
            continue
        # tier is the human-readable severity 1..5 (used for the HTML badge
        # and the per-severity cap lookup). weight is the score multiplier —
        # exponential-ish so sev 5 outages dominate sev 2 lifecycle noise
        # the way operators expect them to.
        weight = EVENT_SEVERITY_WEIGHT.get(tier, 0)
        c_linear = count * weight
        # Per-severity cap: sev 4/5 (real problems) get headroom up to 10000;
        # sev 1-3 (lifecycle/warnings) capped at 1000 to prevent chatter from
        # dominating. Cap lookup uses TIER (1..5), not weight.
        cap = LOG_COUNT_CAP_BY_SEVERITY.get(tier, LOG_COUNT_CAP)
        log_count_input = min(count, cap)
        c_log = math.log10(log_count_input + 1) * weight
        raw_linear += c_linear
        raw_log += c_log
        contributions.append({
            "type": event_type,
            "count": count,
            "severity": tier,        # 1..5 for HTML badge
            "weight": weight,         # scoring multiplier — surfaced for transparency
            "contribution_linear": round(c_linear, 2),
            "contribution_log": round(c_log, 2),
            "log_capped": count > cap,
            "log_cap_used": cap,
        })

    ppsd_linear = raw_linear / sites / 7
    ppsd_log = raw_log / sites / 7
    score_linear = max(0, min(100, _curve_linear(ppsd_linear)))
    score_log = max(0, min(100, _curve_log(ppsd_log)))

    sort_key = ("contribution_log" if EVENT_SCORE_MODE == "log"
                else "contribution_linear")
    top_events = sorted(contributions, key=lambda x: x[sort_key], reverse=True)[:5]

    return {
        "label": label,
        "score": score_log if EVENT_SCORE_MODE == "log" else score_linear,
        "score_linear": score_linear,
        "score_log": score_log,
        "raw_points_linear": round(raw_linear, 2),
        "raw_points_log": round(raw_log, 2),
        "ppsd_linear": round(ppsd_linear, 2),
        "ppsd_log": round(ppsd_log, 2),
        "active_mode": EVENT_SCORE_MODE,
        "top_events": top_events,
        "events_matched": len(contributions),
        "events_unmatched": unmatched,
    }


def score_events(event_counts_count_method, num_sites,
                  low_volume_data=None):
    """Signal 2: Device Events (50% weight) — hybrid design.

    Two-pass scoring:
      Pass 1 (high-volume penalty). For each event type with count >=
        HIGH_VOLUME_THRESHOLD (1000), apply a flat penalty:
            sev 4 or 5: -10 points each
            sev 2 or 3: -5  points each
            sev 1:       0  (lifecycle noise — not penalized)
        Rationale: when a single event type fires this many times, we don't
        pretend to score it precisely. We just say "this is bad" and move on.
        Avoids spending API calls paginating through 50,000 LACPD timeouts.

      Pass 2 (low-volume role-weighted curve). For event types with count <
        HIGH_VOLUME_THRESHOLD, fetched per-event via /devices/events/search
        with the model field on each event used to apply the role multiplier.
        Result feeds the existing log-scale severity curve.

    Final score: max(0, min(100, curve_score - high_volume_penalty)).

    Args:
      event_counts_count_method: {event_type: count} from get_event_counts.
                                  Used to identify high-volume event types
                                  (penalty path) and as a fallback when
                                  low_volume_data is None (no role weighting).
      num_sites:                  int, used to normalize ppsd.
      low_volume_data:            dict from fetch_low_volume_events or None.
                                  When present, its weighted_counts feed the
                                  curve. When None, falls back to using
                                  count-method data without role weighting
                                  (degraded mode for orgs where the search
                                  fetch failed).

    Returns:
        {
          "score":             int (final composite-driving score, 0-100),
          "score_pre_penalty": int (curve score before high-vol penalty),
          "high_vol_penalty":  int (points subtracted),
          "high_vol_event_types": list (full breakdown for display),
          "low_vol_score_detail": dict (full breakdown for display),
          # Back-compat fields mirroring the curve side
          "raw_points_log": float, "raw_points_linear": float,
          "ppsd_log": float, "ppsd_linear": float,
          "top_events": list, "events_matched": int, "events_unmatched": int,
          "active_mode": str,
        }
    """
    counts = event_counts_count_method or {}

    # ── Pass 1: high-volume penalty ─────────────────────────────────────
    sev_45_penalty_per = 10
    sev_23_penalty_per = 5
    high_vol_event_types = []   # for HTML display
    high_vol_penalty = 0

    for event_type, count in counts.items():
        if count < HIGH_VOLUME_THRESHOLD:
            continue
        # Role-conditional events (SW_PORT_DOWN etc.) score only on core /
        # distribution devices. This loop sees aggregated counts without
        # device model, so we can't apply the role filter — skip these
        # events entirely. The role-aware path (-i mode) handles them
        # correctly. Without -i, they contribute zero — by design.
        if event_type in ROLE_CONDITIONAL_EVENTS:
            continue
        tier = EVENT_SEVERITY.get(event_type)
        if tier is None:
            # Unscored event type with high volume — don't penalize (we don't
            # know if it's bad). Surface the count separately if needed.
            continue
        if tier in (4, 5):
            penalty = sev_45_penalty_per
        elif tier in (2, 3):
            penalty = sev_23_penalty_per
        else:
            penalty = 0   # sev 1 lifecycle, no penalty
        high_vol_penalty += penalty
        high_vol_event_types.append({
            "type": event_type,
            "count": count,
            "severity": tier,
            "penalty": penalty,
        })

    # Sort high-vol display by penalty desc then count desc
    high_vol_event_types.sort(
        key=lambda x: (-x["penalty"], -x["count"])
    )

    # ── Pass 2: low-volume role-weighted curve ──────────────────────────
    # Build the input for the curve. Prefer role-weighted counts from the
    # search fetch; fall back to raw counts from /count if search wasn't done.
    if low_volume_data and low_volume_data.get("weighted_counts"):
        curve_input = low_volume_data["weighted_counts"]
        role_weighted = True
    else:
        # Degraded mode: use raw counts of just the low-volume types from
        # the /count response. No role weighting available — and so we
        # also drop ROLE_CONDITIONAL_EVENTS, which would otherwise pollute
        # the score with access-port noise we can't distinguish.
        curve_input = {
            t: c for t, c in counts.items()
            if c < HIGH_VOLUME_THRESHOLD
            and t not in ROLE_CONDITIONAL_EVENTS
        }
        role_weighted = False

    low_vol_detail = _score_events_one_method(
        curve_input, num_sites, label="low_volume"
    )

    score_pre_penalty = (low_vol_detail["score_log"]
                         if EVENT_SCORE_MODE == "log"
                         else low_vol_detail["score_linear"])
    final_score = max(0, min(100, score_pre_penalty - high_vol_penalty))

    return {
        "score":             final_score,
        "score_pre_penalty": score_pre_penalty,
        "high_vol_penalty":  high_vol_penalty,
        "high_vol_event_types":  high_vol_event_types,
        "low_vol_score_detail":  low_vol_detail,
        "low_vol_role_weighted": role_weighted,
        "low_vol_meta": {
            "pages_fetched":    (low_volume_data or {}).get("pages_fetched", 0),
            "core_dist_events": (low_volume_data or {}).get("core_dist_events", 0),
            "total_events":     (low_volume_data or {}).get("total_events", 0),
            "truncated":        (low_volume_data or {}).get("truncated", False),
        },
        # Back-compat fields mirroring the curve side
        "raw_points_log":    low_vol_detail["raw_points_log"],
        "raw_points_linear": low_vol_detail["raw_points_linear"],
        "ppsd_log":          low_vol_detail["ppsd_log"],
        "ppsd_linear":       low_vol_detail["ppsd_linear"],
        "top_events":        low_vol_detail["top_events"],
        "events_matched":    low_vol_detail["events_matched"],
        "events_unmatched":  low_vol_detail["events_unmatched"],
        "active_mode":       EVENT_SCORE_MODE,
    }


def score_marvis(wired_marvis_count, num_sites):
    """Signal 3: Marvis Actions (10% weight) — wired-only.

    `wired_marvis_count` is the count of Marvis Actions in the "switch" and
    "layer_1" categories only. Categories "ap", "connectivity", "gateway" are
    filtered out in the caller.
    """
    if num_sites == 0:
        return 75
    rate_val = wired_marvis_count / num_sites
    if rate_val == 0:
        return 100
    elif rate_val < 0.1:
        return round(100 - rate_val * 200)
    elif rate_val < 0.3:
        return round(80 - (rate_val - 0.1) * 100)
    elif rate_val < 1.0:
        return round(60 - (rate_val - 0.3) * 28.6)
    else:
        return max(0, round(40 - (rate_val - 1.0) * 10))


def score_best_practice(bpdu_pct, storm_pct, protect_re, vmac_pct,
                         firmware_pct, vc_preprov_pct=100):
    """Signal 4: Best Practice Audit (10% weight) — 6 checks averaged.

    Checks (each 0-100):
      1. bpdu_pct       — % of access ports with BPDU guard enabled
      2. storm_pct      — % of access ports with storm control configured
      3. protect_re     — % of templates with Protect-RE enabled (or bool
                           for back-compat: True→100, False→0)
      4. vmac_pct       — % of VCs using virtual MAC (vmac)
      5. firmware_pct   — % of switches on the current firmware baseline
      6. vc_preprov_pct — % of VCs that are preprovisioned (roles locked
                          in via switch config rather than runtime-elected)

    Orgs with zero VCs get vc_preprov_pct = 100 by default — there's nothing
    to score against. Same convention as vmac_pct.
    """
    # Back-compat: callers passing True/False get converted to 100/0.
    # New callers pass the percentage directly.
    if isinstance(protect_re, bool):
        protect_re_score = 100 if protect_re else 0
    else:
        protect_re_score = protect_re
    return round((bpdu_pct + storm_pct + protect_re_score + vmac_pct
                   + firmware_pct + vc_preprov_pct) / 6, 1)


def score_drift(drift_report):
    """Signal 5: Config Drift (10% weight).

    Maps a drift_detector.OrgDriftReport onto a 0–100 score, tiered by the
    report's severity classification (now ratio-only after SLE correlation
    was removed for false-positive issues):

      - suffering →  0–49  (>= 20% of switches have CLI commits)
      - watch     → 50–84  (5–20% drift ratio)
      - healthy   → 85–100 (<5% drift ratio)

    Continuous within each bucket based on drift ratio so two suffering orgs
    with 22% vs 80% CLI drift produce meaningfully different scores.

    Returns 75 (neutral) if the drift report is None — happens when the
    drift_detector module is unavailable or an exception was caught during
    discovery. Neutral-score behavior matches how score_sle handles missing
    SLE data.
    """
    if drift_report is None:
        return 75  # neutral — no drift data available

    sev = drift_report.severity
    ratio = drift_report.drift_ratio  # 0.0..1.0

    if sev == "suffering":
        # 0–49: scale on drift ratio. 20% drift → 49; 100% drift → 0.
        # Steeper penalty than the old at_risk tier because this is now
        # the worst tier (no critical above it).
        return max(0, round(49 - (ratio - 0.20) * 61))

    if sev == "watch":
        # 50–84: scale on drift ratio within the 5–20% band
        # (5% → 84, 20% → 50)
        return max(50, round(84 - (ratio - 0.05) * 227))

    # healthy
    # 85–100: near-perfect when no drift, slight penalty under 5%
    # (0% drift → 100, 5% drift → 85)
    return max(85, round(100 - ratio * 300))


def compute_composite(scores):
    """Weighted composite of the 5 signal scores. No multipliers — cross-
    domain penalty was removed with the wireless signals."""
    return round(sum(scores[k] * WEIGHTS[k] for k in WEIGHTS), 1)


def bucket_label(score):
    # Three-tier model. Aligns with HANDOFF_SCORE_THRESHOLD=70 (any org
    # below Healthy gets a handoff package), the dashboard KPI tile
    # thresholds, and the README's documented score buckets.
    #
    # Note: the silently-suffering classifier uses a TIGHTER threshold
    # (composite < 40, matching the Critical bucket boundary), not the
    # below-Healthy threshold. Silent Watch-tier orgs are visible in the
    # table but don't get the silently-suffering marker — that's reserved
    # for the worst-of-the-worst silent orgs.
    if score >= 70:
        return "Healthy"
    elif score >= 40:
        return "Watch"
    else:
        return "Critical"


def bucket_emoji(bucket):
    return {"Healthy": "🟢", "Watch": "🟠", "Critical": "🔴"}.get(bucket, "⚪")


# ── Delta tracking ───────────────────────────────────────────────────────────

def load_previous_data(path=DATA_FILE):
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_current_data(data, path=DATA_FILE):
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"  Warning: could not save delta data: {e}")


def compute_delta(current, previous):
    """Compute delta between current and previous event counts."""
    delta = {}
    for key in current:
        prev_val = previous.get(key, 0)
        curr_val = current[key]
        diff = curr_val - prev_val
        delta[key] = {"current": curr_val, "previous": prev_val, "delta": diff}
    return delta


def format_delta(val, prev_val):
    diff = val - prev_val
    if diff > 0:
        return f"↑{diff}"
    elif diff < 0:
        return f"↓{abs(diff)}"
    return "—"


# ── HTML report ──────────────────────────────────────────────────────────────

def build_html_report(results, path, total_api_calls):
    import html as _html
    ts = datetime.now().strftime("%B %d, %Y at %H:%M")

    # ── Helpers ──────────────────────────────────────────────────────────
    def score_color(v):
        if v >= 80: return "#16a34a"
        if v >= 60: return "#ca8a04"
        if v >= 40: return "#ea580c"
        return "#dc2626"

    def bucket_class(b):
        return {"Healthy": "h", "Watch": "w", "Critical": "c"}.get(b, "u")

    def trend_html(t):
        if t is None:
            return '<span class="trend-new">new</span>'
        if t > 2:
            return f'<span class="trend-up">↑ {t:+.0f}</span>'
        if t < -2:
            return f'<span class="trend-down">↓ {t:+.0f}</span>'
        return '<span class="trend-flat">— stable</span>'

    def one_line_summary(r):
        """Worst-signal-driven one-liner. Used as a row preview."""
        nar = (r.get("narrative") or "").strip()
        if nar:
            parts = nar.split(". ", 1)
            if len(parts) == 2 and parts[0].endswith(")"):
                return parts[1]
            return nar
        return f"Score {r['composite_score']}/100."

    def worst_signal_label(r):
        """Name of the lowest-scoring signal — used in the table."""
        sc = r.get("scores") or {}
        if not sc:
            return "—"
        worst = min(sc.items(), key=lambda kv: kv[1])
        return f"{worst[0].replace('_', ' ').title()} ({worst[1]:.0f})"

    # ── Lightweight markdown → HTML for handoff rendering ────────────────
    # Handles only the constructs _build_handoff_markdown emits: ATX
    # headings, bold/italic/code spans, fenced code blocks, bulleted lists,
    # numbered lists, tables, and paragraphs. No external library.
    def md_to_html(md):
        import re as _re
        if not md:
            return ""
        lines = md.split("\n")
        out = []
        i = 0
        in_list = None  # 'ul' | 'ol' | None
        in_code = False
        code_buf = []

        def close_list():
            nonlocal in_list
            if in_list:
                out.append(f"</{in_list}>")
                in_list = None

        def inline(text):
            # Order matters: code first (so we don't process markdown inside)
            text = _html.escape(text)
            text = _re.sub(r'`([^`]+)`', r'<code>\1</code>', text)
            text = _re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', text)
            text = _re.sub(r'(?<!\*)\*([^*\n]+)\*(?!\*)', r'<em>\1</em>', text)
            return text

        while i < len(lines):
            line = lines[i]
            stripped = line.rstrip()

            # Fenced code block
            if stripped.startswith("```"):
                if in_code:
                    out.append("<pre><code>" + _html.escape("\n".join(code_buf)) + "</code></pre>")
                    code_buf = []
                    in_code = False
                else:
                    close_list()
                    in_code = True
                i += 1
                continue
            if in_code:
                code_buf.append(line)
                i += 1
                continue

            # Headings
            m = _re.match(r'^(#{1,6})\s+(.*)$', stripped)
            if m:
                close_list()
                level = len(m.group(1))
                out.append(f"<h{level}>{inline(m.group(2))}</h{level}>")
                i += 1
                continue

            # Tables — detect a header line with pipes followed by a separator
            if "|" in stripped and i + 1 < len(lines) and _re.match(r'^[\s|:\-]+$', lines[i+1].strip()):
                close_list()
                # Collect table rows until a blank or non-pipe line
                header_cells = [c.strip() for c in stripped.strip("|").split("|")]
                rows = []
                j = i + 2  # skip separator
                while j < len(lines) and "|" in lines[j] and lines[j].strip():
                    rows.append([c.strip() for c in lines[j].strip().strip("|").split("|")])
                    j += 1
                tbl = ["<table class='handoff-table'>", "<thead><tr>"]
                tbl += [f"<th>{inline(c)}</th>" for c in header_cells]
                tbl.append("</tr></thead><tbody>")
                for row in rows:
                    tbl.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in row) + "</tr>")
                tbl.append("</tbody></table>")
                out.append("".join(tbl))
                i = j
                continue

            # Bulleted list
            m = _re.match(r'^(\s*)[-*]\s+(.*)$', line)
            if m:
                if in_list != 'ul':
                    close_list()
                    out.append("<ul>")
                    in_list = 'ul'
                out.append(f"<li>{inline(m.group(2))}</li>")
                i += 1
                continue

            # Numbered list
            m = _re.match(r'^(\s*)\d+\.\s+(.*)$', line)
            if m:
                if in_list != 'ol':
                    close_list()
                    out.append("<ol>")
                    in_list = 'ol'
                out.append(f"<li>{inline(m.group(2))}</li>")
                i += 1
                continue

            # Blank → close list, paragraph break
            if not stripped:
                close_list()
                i += 1
                continue

            # Plain paragraph
            close_list()
            out.append(f"<p>{inline(stripped)}</p>")
            i += 1

        close_list()
        if in_code:  # unclosed fence — best-effort flush
            out.append("<pre><code>" + _html.escape("\n".join(code_buf)) + "</code></pre>")
        return "\n".join(out)

    # ── Compose the per-org sidebar HTML (one fragment per org) ──────────
    def sidebar_fragment(r):
        """Full per-org detail rendered as an HTML string. The browser
        injects this into the sidebar when the operator clicks the row."""
        sc = r["composite_score"]
        bkt = r["bucket"]
        org_id_str = r.get("org_id") or ""
        # Per-org site_id → name map fetched at collection time. May be
        # empty for old saved JSON; format_site() falls back to 8-char id.
        site_names = r.get("site_names") or {}
        scores = r.get("scores") or {}
        bp = r.get("best_practice") or {}
        ma = r.get("marvis_analysis") or {}
        esd = r.get("events_score_detail") or {}
        wsl = r.get("wired_sle") or {}
        drift = r.get("drift") or {}
        narrative = (r.get("narrative") or "").strip()
        recs = r.get("recommendations") or []

        # Five signal mini-cards
        signal_cards = []
        for label, key in [("SLE", "sle"), ("Events", "events"),
                           ("Marvis", "marvis"), ("Best Pr.", "best_practice"),
                           ("Drift", "drift")]:
            s = scores.get(key, 0)
            signal_cards.append(
                f'<div class="sig"><div class="sig-l">{label}</div>'
                f'<div class="sig-v" style="color:{score_color(s)}">{s:.0f}</div>'
                f'<div class="sig-bar"><div style="width:{min(s, 100)}%;background:{score_color(s)}"></div></div></div>'
            )

        # Best practice chips
        bp_chips = []
        if bp:
            checks = [
                (f"BPDU {bp.get('bpdu_pct', 0):.0f}%", bp.get("bpdu_pct", 0) >= 80),
                (f"Storm {bp.get('storm_pct', 0):.0f}%", bp.get("storm_pct", 0) >= 80),
            ]
            pr_pct = bp.get("protect_re_pct")
            if pr_pct is not None:
                checks.append((f"ProtRE {pr_pct:.0f}%", pr_pct >= 80))
            else:
                checks.append((f"ProtRE: {'Yes' if bp.get('protect_re') else 'No'}",
                               bp.get("protect_re", False)))
            checks.extend([
                (f"FW {bp.get('firmware_pct', 0):.0f}%", bp.get("firmware_pct", 0) >= 80),
                (f"vMAC {bp.get('vmac_pct', 0):.0f}%", bp.get("vmac_pct", 0) >= 80),
            ])
            vcv = vc_preprov_view(bp.get("vc_preprov_detail"))
            if vcv["total"] > 0:
                if vcv["pct"] is None:
                    checks.append((f"VC preprov: none checked (0/{vcv['total']})", True))
                else:
                    checks.append((f"VC preprov {vcv['pct']}% "
                                   f"({vcv['preprov']}/{vcv['checked']} checked)",
                                   vcv["pct"] >= 80))
            for label, ok in checks:
                bp_chips.append(
                    f'<span class="chip {"chip-good" if ok else "chip-bad"}">{label}</span>'
                )

        # VC preprovisioning detail — names the runtime-elected VCs so the
        # recommendation is actionable, and discloses what wasn't checked.
        vc_detail_html = ""
        vcv = vc_preprov_view(bp.get("vc_preprov_detail"))
        if vcv["total"] and (vcv["runtime"] or vcv["unchecked"]):
            vc_items = []
            for vc in vcv["non_preprov"]:
                site_lbl = format_site(vc.get("site_id", ""), site_names)
                bits = [b for b in (site_lbl, vc.get("model", ""),
                                    f"{vc.get('member_count', 0)} members" if vc.get("member_count") else "",
                                    f"MAC {vc.get('vc_mac', '')}" if vc.get("vc_mac") else "") if b]
                vc_items.append(
                    f'<li><strong>{_html.escape(vc.get("name") or "(unnamed)")}</strong>'
                    f' <span class="muted">· {_html.escape(" · ".join(bits))}</span></li>')
            # First 10 inline; the rest behind a <details> so large orgs
            # stay readable but every VC is still reachable.
            if len(vc_items) > 10:
                rest = vc_items[10:]
                vc_items = vc_items[:10] + [
                    f'<li style="list-style:none;margin-left:-18px;"><details>'
                    f'<summary class="muted" style="cursor:pointer;">Show {len(rest)} more</summary>'
                    f'<ul style="margin:4px 0 0 18px;padding:0;">{"".join(rest)}</ul>'
                    f'</details></li>']
            unchecked_note = ""
            if vcv["unchecked"]:
                parts = []
                if vcv["disconnected"]:
                    parts.append(f'{vcv["disconnected"]} disconnected')
                if vcv["errors"]:
                    parts.append(f'{vcv["errors"]} lookup failed')
                unchecked_note = (
                    f'<div class="muted" style="font-size:11px;margin-top:6px;">'
                    f'{vcv["unchecked"]} of {vcv["total"]} VCs not checked'
                    + (f' ({", ".join(parts)})' if parts else "")
                    + ' — preprovisioning state can only be read from a connected VC master.</div>')
            if vc_items:
                vc_detail_html = (
                    f'<div class="vc-detail"><div class="sle-findings-header">'
                    f'Runtime-elected Virtual Chassis ({vcv["runtime"]})</div>'
                    f'<ul style="margin:4px 0 0 18px;padding:0;font-size:12px;line-height:1.6;">'
                    f'{"".join(vc_items)}</ul>'
                    f'<div class="muted" style="font-size:11px;margin-top:4px;">'
                    f'Find in Mist: Switches → search by name or MAC → open the VC '
                    f'→ Virtual Chassis settings.</div>{unchecked_note}</div>')
            elif unchecked_note:
                vc_detail_html = f'<div class="vc-detail">{unchecked_note}</div>'

        # Top events
        top_events = esd.get("top_events", []) or []
        events_section = ""
        if top_events:
            rows = []
            for ev in top_events[:8]:
                raw_type = ev.get("type", "")
                etype = _html.escape(format_event_label(raw_type))
                count = ev.get("count", 0)
                sev = ev.get("severity", 0)
                rows.append(
                    f'<tr><td><code>{etype}</code></td>'
                    f'<td class="num">{count:,}</td>'
                    f'<td class="num">sev {sev}</td></tr>'
                )
            events_section = f'''
              <h4>Top events</h4>
              <table class="sb-table">
                <tr><th>Event type</th><th class="num">Count</th><th class="num">Severity</th></tr>
                {"".join(rows)}
              </table>'''

        # Worst sites by critical events — `-i`-only feature. Buckets every
        # event in WORST_SITE_EVENT_TYPES by site_id, ranks by weighted
        # points (count × severity weight). Shows top 5. The data field
        # is absent for non-`-i` collections; section is hidden in that case.
        worst_sites_section = ""
        per_site_events_map = esd.get("per_site_events") or {}
        if per_site_events_map:
            # Rank sites by weighted points, descending
            ranked = sorted(
                per_site_events_map.items(),
                key=lambda kv: kv[1].get("weighted_points", 0),
                reverse=True,
            )
            # Filter out trivial sites — a single sev 5 event scores 30
            # points. Threshold of 30 means we show any site with at least
            # one critical event, but hide sites with empty buckets.
            ranked = [(sid, b) for sid, b in ranked
                      if b.get("weighted_points", 0) >= 30]
            top5 = ranked[:5]
            if top5:
                rows_ws = []
                for site_id_full, bucket in top5:
                    site_label = format_site(site_id_full, site_names)
                    pts = bucket.get("weighted_points", 0)
                    event_counts = bucket.get("event_counts") or {}
                    # Top event type for this site — what to investigate first
                    top_event = max(event_counts.items(), key=lambda kv: kv[1])
                    top_event_label = format_event_label(top_event[0])
                    top_event_count = top_event[1]
                    # Compact summary of the other event-type counts
                    total_events_at_site = sum(event_counts.values())
                    rows_ws.append(
                        f'<tr>'
                        f'<td>{_html.escape(site_label)}</td>'
                        f'<td class="num">{pts:,.0f}</td>'
                        f'<td class="num">{total_events_at_site:,}</td>'
                        f'<td><span class="ws-top-event">'
                        f'{_html.escape(top_event_label)} '
                        f'<span class="ws-top-event-n">×{top_event_count:,}</span>'
                        f'</span></td>'
                        f'</tr>'
                    )
                worst_sites_section = f'''
              <h4>Worst sites by critical events
                <span class="sb-section-sub">top {len(top5)} · sev 5 + core/dist port-down · last 7 days</span>
              </h4>
              <table class="sb-table">
                <tr>
                  <th>Site</th>
                  <th class="num">Weighted pts</th>
                  <th class="num">Total events</th>
                  <th>Top event</th>
                </tr>
                {"".join(rows_ws)}
              </table>'''

        # Drift findings — unified list of all drifted switches (SLE
        # correlation removed). Operator + commit time still useful even
        # without a correlation claim.
        drift_section = ""
        drifted = (drift.get("drifted_switches") or []) if drift else []
        if drifted:
            items = []
            for f in drifted[:5]:
                items.append(
                    f'<div class="drift-item">'
                    f'<div class="drift-name">{_html.escape(f.get("name", ""))}</div>'
                    f'<div class="drift-meta">'
                    f'  by <code>{_html.escape(f.get("commit_user", ""))}</code> '
                    f'  at {_html.escape(f.get("commit_time", ""))}</div>'
                    + '</div>'
                )
            drift_section = f'''
              <h4>Drift findings ({len(drifted)} switch{"es" if len(drifted) != 1 else ""})</h4>
              {"".join(items)}'''

        # SLE summary
        # SLE drill-down — per-metric averages + top affected sites
        sle_section = ""
        if wsl and wsl.get("total_cells"):
            deg = wsl.get("degraded_cells", 0)
            tot = wsl.get("total_cells", 0)
            sites_with_data = wsl.get("sites_with_data", 0)
            metric_avgs = wsl.get("metrics") or {}
            findings = wsl.get("site_findings") or []

            # Per-metric breakdown bar — show all 4 metrics with their average value
            METRIC_LABELS = {
                "switch-health-v2":   "Switch health",
                "switch-throughput":  "Throughput",
                "switch-stc-v4":      "Successful connect",
                "switch-bandwidth-v2": "Bandwidth",
            }
            # Per-metric reporting count (how many sites reported each metric).
            # Used to (a) suppress metrics no site reported and (b) tag metrics
            # with "(sparse)" when fewer than 5% of sites reported them.
            #
            # "Sparse" is only meaningful when the portfolio is large enough
            # that 5% is a useful denominator. For a 1-site or 10-site org,
            # "1 of N sites reported" isn't sparse — it's just the data.
            # We require sites_with_data >= 20 before treating any metric as
            # sparse. Below that, the user sees every reported metric without
            # caveat, since the absolute count is the more honest framing.
            metric_counts_map = wsl.get("metric_counts") or {}
            SPARSE_MIN_SITES = 20
            sparse_threshold = (int(sites_with_data * 0.05)
                                if sites_with_data >= SPARSE_MIN_SITES
                                else 0)
            metric_rows = []
            # Detect whether this saved JSON has the new metric_counts field.
            # Old saved JSON (collected before the missing-metric fix) has no
            # metric_counts at all. For old data, we can't trust the
            # reporting_count == 0 check (it'd suppress every metric), so we
            # fall back to the simpler "key not in metric_avgs" suppression.
            has_metric_counts = bool(metric_counts_map)
            for mkey, mlabel in METRIC_LABELS.items():
                if mkey not in metric_avgs:
                    # Metric not reported by ANY site — don't show the row.
                    # "Missing" doesn't mean 0% (the old display bug); it
                    # means we have no data to display.
                    continue
                reporting_count = metric_counts_map.get(mkey, 0)
                # New-format saved JSON only: also suppress when reporting
                # count is explicitly 0. This covers a subtle case where
                # the metric appears in metric_avgs (e.g., as 0.0) but no
                # site actually contributed a real value — guards against
                # any edge case where the two fields disagree.
                if has_metric_counts and reporting_count == 0:
                    continue
                val = metric_avgs[mkey]   # 0-100
                is_sparse = (sites_with_data > 0
                             and reporting_count > 0
                             and reporting_count < sparse_threshold)
                # Color — use degradation threshold (90) as boundary
                if val >= 95:
                    bar_color = "var(--green-500)"
                elif val >= 90:
                    bar_color = "var(--amber-500)"
                else:
                    bar_color = "var(--red-500)"
                # Sparse label appended next to the metric name. For ALL
                # metrics also note the reporting sample so the user can
                # judge confidence.
                sparse_note = ""
                if is_sparse:
                    sparse_note = (
                        f' <span class="sle-metric-sparse" '
                        f'title="Only {reporting_count} of {sites_with_data} '
                        f'sites reported this metric — value may not be '
                        f'representative of the portfolio">(sparse)</span>'
                    )
                metric_rows.append(
                    f'<div class="sle-metric">'
                    f'<div class="sle-metric-name">{mlabel}{sparse_note}</div>'
                    f'<div class="sle-metric-bar"><div style="width:{val:.0f}%;background:{bar_color}"></div></div>'
                    f'<div class="sle-metric-val">{val:.1f}%</div>'
                    f'</div>'
                )

            # Top affected (site, metric) findings — surface root-cause classifiers
            findings_html = ""
            if findings:
                items = []
                for f in findings:
                    site_id_full = f.get("site_id") or ""
                    site_label = format_site(site_id_full, site_names)
                    metric_name = METRIC_LABELS.get(f.get("metric", ""), f.get("metric", ""))
                    site_val = (f.get("site_value", 0) or 0) * 100
                    classifier = f.get("top_classifier") or "—"
                    cls_count = f.get("top_classifier_degraded", 0) or 0
                    err = f.get("error")
                    # Per-site Exclude button: marks the site as excluded from
                    # the SLE score for this org (user assertion, e.g., known
                    # maintenance window or decommissioned site). Persisted in
                    # localStorage. Site_id is the full UUID since the score
                    # recomputation uses it to look up cell contributions.
                    exclude_btn = (
                        f'<button class="sle-exclude-btn" '
                        f'data-org-id="{_html.escape(org_id_str)}" '
                        f'data-site-id="{_html.escape(site_id_full)}" '
                        f'title="Exclude this site from the SLE score (e.g., '
                        f'maintenance, decommissioned, or known-broken upstream). '
                        f'Persists in your browser.">'
                        f'Exclude</button>'
                    )
                    # Drill-down status. New collections set `unavailable`
                    # (404 under every metric name) or a short `error`
                    # ("HTTP 500"). Older saved JSON stored the raw exception
                    # text, so pull the status code out of that too.
                    status_m = _re_role.match(r"(\d{3}) (Client|Server) Error", str(err or ""))
                    unavailable = f.get("unavailable") or (status_m and status_m.group(1) == "404")
                    if unavailable:
                        meta = ('<span class="muted">No classifier breakdown available '
                                'for this metric at this site.</span>')
                    elif err:
                        code = status_m.group(1) if status_m else str(err)[:40]
                        meta = (f'<span class="muted">Classifier lookup failed '
                                f'({_html.escape("HTTP " + code if status_m else code)}).</span>')
                    else:
                        meta = (f'Top classifier: <code>{_html.escape(classifier)}</code>'
                                + (f' ({cls_count:,.0f} degraded user-min)' if cls_count else ''))
                    items.append(
                        f'<div class="sle-finding" data-site-id="{_html.escape(site_id_full)}">'
                        f'<div class="sle-finding-name">'
                        f'{_html.escape(site_label)} · {metric_name} '
                        f'<span class="sle-finding-val">{site_val:.0f}%</span>'
                        f'</div>'
                        f'<div class="sle-finding-meta">{meta}</div>'
                        f'{exclude_btn}'
                        f'</div>'
                    )
                # Header states the real total. Drill-down covers only the
                # worst `max_pairs` (30) degraded pairs to bound API cost, so
                # the degraded-pair count can exceed the findings count.
                n_degraded = len(wsl.get("degraded_pairs") or []) or len(findings)
                if n_degraded > len(findings):
                    header = (f'Top affected — worst {len(findings)} of {n_degraded} '
                              f'degraded pairs')
                else:
                    header = f'Top affected ({len(findings)} pair{"s" if len(findings) != 1 else ""})'
                # 8 inline, the rest behind a <details>. Rows stay in the DOM,
                # so the per-site Exclude buttons and exclusion styling still
                # apply to collapsed rows.
                if len(items) > 8:
                    items = items[:8] + [
                        f'<details class="sle-more"><summary class="muted" '
                        f'style="cursor:pointer;font-size:12px;margin:6px 0;">'
                        f'Show {len(items) - 8} more</summary>{"".join(items[8:])}</details>']
                findings_html = (
                    f'<div class="sle-findings-header">{header}</div>'
                    + "".join(items)
                )

            # Embed the raw cell data as a data attribute on the SLE block.
            # We can't use a `<script type="application/json">` tag here
            # because this entire HTML fragment ends up serialized into
            # a JSON-string value inside another `<script>` tag (the
            # `const SIDEBAR = {...}` declaration at the bottom of the
            # page). A nested `</script>` substring inside that JSON
            # string would terminate the outer script tag and break
            # everything. A data attribute is safe — only `<`, `>`, `&`,
            # `"` need escaping, all standard HTML attribute escaping.
            degraded_pairs_raw = wsl.get("degraded_pairs") or []
            sle_data_json = json.dumps({
                "sites_with_data": sites_with_data,
                "degraded_pairs": [
                    {"site_id": p.get("site_id"), "metric": p.get("metric")}
                    for p in degraded_pairs_raw if p.get("site_id")
                ],
            })

            sle_section = (
                f'<div class="sle-block" data-org-id="{_html.escape(org_id_str)}" '
                f'data-sle-data="{_html.escape(sle_data_json)}">'
                f'<h4>Wired SLE — '
                f'<span class="sle-degraded-count">{deg}</span>/'
                f'<span class="sle-total-count">{tot}</span> cells degraded'
                f'<span class="sle-score-adjustment" style="display:none"></span>'
                f'</h4>'
                f'<div class="sle-summary">'
                f'<span class="sle-summary-meta">'
                f'<span class="sle-sites-count">{sites_with_data}</span> sites with data · '
                f'threshold &lt; 90%'
                f'<span class="sle-exclusion-note" style="display:none"></span>'
                f'</span>'
                f'</div>'
                + (f'<div class="sle-metrics">{"".join(metric_rows)}</div>' if metric_rows else "")
                + findings_html
                + '</div>'
            )

        # Marvis drill-down — per-symptom breakdown
        marvis_section = ""
        if ma and ma.get("count"):
            sym_dict = ma.get("symptoms") or {}
            # Sort symptoms descending by count
            sorted_syms = sorted(sym_dict.items(), key=lambda kv: kv[1], reverse=True)
            sym_max = max((c for _, c in sorted_syms), default=1)
            sym_rows = []
            for sym, cnt in sorted_syms[:10]:
                pct_w = max(8, (cnt / sym_max) * 100)   # min 8% width so labels stay readable
                sym_label = sym.replace("_", " ")
                sym_rows.append(
                    f'<div class="marvis-symptom">'
                    f'<div class="marvis-symptom-name">{_html.escape(sym_label)}</div>'
                    f'<div class="marvis-symptom-bar"><div style="width:{pct_w:.0f}%"></div></div>'
                    f'<div class="marvis-symptom-count">{cnt}</div>'
                    f'</div>'
                )
            marvis_section = (
                f'<h4>Marvis Actions — {ma["count"]} wired</h4>'
                + (f'<div class="marvis-symptoms">{"".join(sym_rows)}</div>' if sym_rows else "")
            )

        # Silence signals — engagement summary
        tickets   = r.get("tickets") or {}
        marvis_e  = r.get("marvis_engagement") or {}
        webhooks  = r.get("webhooks") or {}
        silence_d = r.get("silence") or {}
        silence_section = ""
        tier = silence_d.get("tier", "unknown")
        # Match the dashboard row-mark logic: 🔇 only when silently suffering
        # (silent AND in the Critical bucket — composite < 40). A silent
        # Watch-tier org is "silent + watching"; we reserve the silently-
        # suffering label for the sharpest worst-of-the-worst signal.
        is_silently_suffering = (tier == "silent" and sc < 40)
        tier_emoji = "🔇" if is_silently_suffering else ""
        tier_text  = {
            "silent":  ("Silently suffering — problems with no support engagement"
                        if is_silently_suffering
                        else "Silent — no support engagement detected"),
            "quiet":   "Quiet — limited engagement",
            "vocal":   "Vocal — actively engaged with support",
            "unknown": "Unknown — engagement signals unavailable",
        }.get(tier, "Unknown")
        # Per-channel signal lines
        comp = silence_d.get("components") or {}
        ch_lines = []
        # Tickets line
        if tickets.get("error"):
            err = _html.escape(str(tickets["error"])[:80])
            ch_lines.append(f'<li><span class="ch-status ch-unknown">unknown</span> Tickets — API error: <code>{err}</code></li>')
        else:
            tk_total = tickets.get("total", 0) or 0
            tk_open  = tickets.get("open", 0) or 0
            tk_w     = tickets.get("window_days", 30)
            tk_7d    = tickets.get("total_7d", 0) or 0
            tk_7d_open = tickets.get("open_7d", 0) or 0
            stat_class = {"silent": "ch-silent", "engaged": "ch-engaged"}.get(comp.get("tickets"), "ch-unknown")
            ch_lines.append(
                f'<li><span class="ch-status {stat_class}">{comp.get("tickets", "?")}</span> '
                f'Tickets — {tk_total} in {tk_w}d ({tk_open} open) '
                f'<span class="ticket-recent">· {tk_7d} in last 7d ({tk_7d_open} open)</span></li>'
            )
        # Webhooks line
        if webhooks.get("error"):
            err = _html.escape(str(webhooks["error"])[:80])
            ch_lines.append(f'<li><span class="ch-status ch-unknown">unknown</span> Webhooks — API error: <code>{err}</code></li>')
        else:
            wh_e = webhooks.get("enabled", 0) or 0
            wh_t = webhooks.get("total", 0) or 0
            stat_class = {"silent": "ch-silent", "engaged": "ch-engaged"}.get(comp.get("webhooks"), "ch-unknown")
            topics = webhooks.get("topics_covered") or []
            topics_str = (", ".join(topics[:3]) + (f" +{len(topics)-3}" if len(topics) > 3 else "")) if topics else "no topics"
            ch_lines.append(
                f'<li><span class="ch-status {stat_class}">{comp.get("webhooks", "?")}</span> '
                f'Webhooks — {wh_e}/{wh_t} enabled ({_html.escape(topics_str)})</li>'
            )
        silence_section = f'''
          <div class="silence-block silence-{tier}">
            <div class="silence-header">
              <span class="silence-emoji">{tier_emoji}</span>
              <span class="silence-tier-name">{tier_text}</span>
              <span class="silence-score-val">engagement {1.0 - silence_d.get("score", 0):.2f}</span>
            </div>
            <ul class="silence-channels">{"".join(ch_lines)}</ul>
          </div>'''

        # Recommendations
        rec_section = ""
        if recs:
            rec_items = "".join(f'<li>{_html.escape(rec)}</li>' for rec in recs[:8])
            rec_section = f'<h4>Recommendations</h4><ul class="recs">{rec_items}</ul>'

        # Handoff package — only for attention-needed orgs
        handoff_section = ""
        if sc < HANDOFF_SCORE_THRESHOLD:
            try:
                handoff_md = _build_handoff_markdown(r)
            except Exception as e:
                handoff_md = f"_Could not generate handoff package: {e}_"
            handoff_html = md_to_html(handoff_md)
            # Talking points — guided handoff content, computed from findings.
            # Defaults to the active tab so Field opens the package and sees
            # actionable content, not raw diagnostic dumps.
            try:
                findings = extract_findings(r)
                talking_points_html = _render_talking_points_html(findings)
            except Exception as e:
                talking_points_html = (
                    f'<div class="tp-empty">Could not generate talking points: '
                    f'{_html.escape(str(e))}</div>'
                )
            # Stash the raw markdown in a JS object (escaped via JSON later)
            # rather than as an attribute, to handle multi-line + unicode safely.
            handoff_section = f'''
              <div class="handoff-block">
                <button class="handoff-toggle" data-org-id="{_html.escape(r["org_id"])}">
                  <span class="handoff-icon">📋</span>
                  <span class="handoff-label">Open handoff package</span>
                  <span class="handoff-chevron">▾</span>
                </button>
                <div class="handoff-panel">
                  <div class="annot-mount" data-org-id="{_html.escape(r["org_id"])}"></div>
                  <div class="handoff-actions">
                    <button class="handoff-copy" data-org-id="{_html.escape(r["org_id"])}">
                      Copy as markdown
                    </button>
                    <span class="handoff-copied" style="display:none">Copied!</span>
                  </div>
                  <div class="handoff-tabs">
                    <button class="handoff-tab active" data-tab="talking">Talking points</button>
                    <button class="handoff-tab" data-tab="diag">Diagnostics</button>
                  </div>
                  <div class="handoff-tab-panel" data-tab="talking">{talking_points_html}</div>
                  <div class="handoff-tab-panel" data-tab="diag" style="display:none">
                    <div class="handoff-rendered">{handoff_html}</div>
                  </div>
                </div>
              </div>'''

        # Narrative
        nar_section = ""
        if narrative:
            nar_section = f'<p class="narrative">{_html.escape(narrative)}</p>'

        return f'''
        <div class="sb-content">
          <div class="sb-header">
            <div class="sb-org-name">{_html.escape(r["org_name"])}</div>
            <div class="sb-org-id">{_html.escape(r["org_id"])}</div>
          </div>
          <div class="sb-score" data-org-id="{_html.escape(r["org_id"])}">
            <div class="sb-score-num" data-orig-score="{sc:.0f}" style="color:{score_color(sc)}">{sc:.0f}</div>
            <div class="sb-score-meta">
              <div class="sb-bucket sb-bucket-{bucket_class(bkt)}" data-orig-bucket="{bkt}">{bkt}</div>
              <div>{trend_html(r.get("score_trend"))}</div>
            </div>
            <div class="sb-counts">
              {r.get("num_switches", 0)} switches · {r.get("num_sites", 0)} sites
            </div>
            <div class="sb-score-adjusted-note" style="display:none"></div>
          </div>
          {silence_section}
          {handoff_section}
          {nar_section}
          <h4>Signal scores</h4>
          <div class="sig-grid">{"".join(signal_cards)}</div>
          {f'<h4>Best practice</h4><div class="chips">{"".join(bp_chips)}</div>' if bp_chips else ""}
          {vc_detail_html}
          {drift_section}
          {sle_section}
          {events_section}
          {worst_sites_section}
          {marvis_section}
          {rec_section}
        </div>'''

    # ── Build per-org row data + sidebar fragments ───────────────────────
    # rows_data is the JSON blob the browser uses for filter/sort.
    # sidebar_html is a {org_id: html_fragment} map injected as JSON.
    rows_data = []
    sidebar_map = {}
    handoff_raw_map = {}   # org_id → raw markdown string (for Copy button)
    for r in results:
        scores = r.get("scores") or {}
        worst_key = min(scores, key=scores.get) if scores else None
        tickets   = r.get("tickets") or {}
        silence   = r.get("silence") or {}
        rows_data.append({
            "org_id":     r["org_id"],
            "org_name":   r["org_name"],
            # Cloud short-name carried into the row for the new Cloud column
            # and filter pill. "unknown" for legacy results without cloud info.
            "cloud":      r.get("cloud", "unknown"),
            "composite":  r["composite_score"],
            "bucket":     r["bucket"],
            "trend":      r.get("score_trend"),
            "scores":     {k: round(v, 1) for k, v in scores.items()},
            "worst":      worst_key.replace("_", " ").title() if worst_key else "—",
            "worst_val":  scores.get(worst_key, 0) if worst_key else 0,
            "marvis_count":  (r.get("marvis_analysis") or {}).get("count", 0) or 0,
            # num_switches is sourced from inventory (len(switches)),
            # which is the authoritative count. We deliberately don't
            # carry num_aps into rows_data: AP count from /orgs/stats has
            # been observed to return 0 for orgs that clearly have APs
            # (token-scope issue, intermittent Mist behavior), so showing
            # it in the dashboard would be misleading. Switches are the
            # unit-of-measure for wired-assurance scoring anyway.
            "num_switches":  r.get("num_switches", 0) or 0,
            "num_sites":     r.get("num_sites", 0) or 0,
            "tickets_30d":   tickets.get("total") if tickets.get("error") is None else None,
            "silence_score": silence.get("score"),
            "silence_tier":  silence.get("tier", "unknown"),
            # Flag for the row-mark: true if this org has any switches that
            # drifted (CLI commits in last 7d). Drives the ⚡ icon next to
            # the org name. Even a single drift is worth surfacing — manual
            # commits outside templates are config-hygiene risk.
            "has_drift": bool(
                (r.get("drift") or {}).get("switches_with_drift", 0)
            ),
            # SLE recompute payload. Carries what the JS needs to recompute
            # the SLE signal score (and thus the composite + bucket) when
            # the user excludes one or more sites. total_cells is the
            # canonical denominator (sum of reported metric cells across
            # sites — already excludes missing-metric cells). per_site_cells
            # maps site_id → count of cells that site contributes, used so
            # exclusion math subtracts the right number. degraded_site_ids
            # tracks which sites have degraded pairs for impact analysis.
            "sle_recompute": (
                {
                    "total_cells":      (r.get("wired_sle") or {}).get("total_cells", 0) or 0,
                    "per_site_cells":   (r.get("wired_sle") or {}).get("per_site_cells") or {},
                    "degraded_pairs":   [
                        {"site_id": p.get("site_id")}
                        for p in ((r.get("wired_sle") or {}).get("degraded_pairs") or [])
                        if p.get("site_id")
                    ],
                }
                if r.get("wired_sle") and (r.get("wired_sle") or {}).get("total_cells", 0)
                else None
            ),
            "summary":    one_line_summary(r),
        })
        sidebar_map[r["org_id"]] = sidebar_fragment(r)
        if r.get("composite_score", 100) < HANDOFF_SCORE_THRESHOLD:
            try:
                # Order: talking points first (the conversational "what to say"),
                # then the existing diagnostic markdown (the technical "what we
                # found"). Field gets the conversation prompt at the top of
                # whatever they paste into Slack/ticket/email.
                handoff_md = _build_handoff_markdown(r)
                findings = extract_findings(r)
                tp_md = _render_talking_points_markdown(findings)
                if tp_md:
                    handoff_raw_map[r["org_id"]] = handoff_md + "\n\n---\n" + tp_md
                else:
                    handoff_raw_map[r["org_id"]] = handoff_md
            except Exception:
                pass  # silently skip if generator fails — UI just won't have a copy

    rows_data.sort(key=lambda x: x["composite"])

    # Aggregate stats for the header
    n = len(rows_data)
    n_critical = sum(1 for r in rows_data if r["composite"] < 40)
    n_watch    = sum(1 for r in rows_data if 40 <= r["composite"] < 70)
    n_healthy  = sum(1 for r in rows_data if r["composite"] >= 70)
    n_attention = n_critical + n_watch
    # "Silently suffering" = below Healthy AND silent engagement tier
    n_silently_suffering = sum(
        1 for r in rows_data
        if r["composite"] < 70 and r.get("silence_tier") == "silent"
    )

    # ── Portfolio Insights ──────────────────────────────────────────────
    # Cross-org patterns computed once, surfaced above the org table.
    # Honest: this is a snapshot of the run, not interactive — these stats
    # describe the full portfolio, not the filtered view.
    from collections import Counter
    portfolio_insights = []

    # Insight 1: Best Practice — orgs scoring < 50% on each major BP metric
    # We separately report each metric since they tell different stories.
    bp_metric_counts = []
    bp_metric_labels = [
        ("bpdu_pct",        "BPDU guard"),
        ("storm_pct",       "storm-control"),
        ("protect_re_pct",  "Protect-RE"),
        ("vmac_pct",        "Virtual MAC"),
        ("vc_preprov_pct",  "VC pre-provision"),
    ]
    for field, label in bp_metric_labels:
        below = 0
        for r in results:
            bp = r.get("best_practice") or {}
            v = bp.get(field)
            if isinstance(v, (int, float)) and v < 50:
                below += 1
        if below > 0:
            bp_metric_counts.append((below, label))
    if bp_metric_counts:
        # Sort descending by count so the worst offender leads
        bp_metric_counts.sort(reverse=True)
        leader = bp_metric_counts[0]
        portfolio_insights.append({
            "headline": f"{leader[0]} of {n} orgs",
            "detail": "Customers not following Best Practices fully",
            "subline": "Template-level standard gaps",
        })

    # Insight 2: Top 3 event types across Critical orgs (composite < 40)
    crit_orgs = [r for r in results if (r.get("composite_score") or 0) < 40]
    n_crit = len(crit_orgs)
    if n_crit > 0:
        # Aggregate event counts across critical orgs by event type
        agg_counter = Counter()
        for r in crit_orgs:
            esd = r.get("events_score_detail") or {}
            for ev in (esd.get("top_events") or []):
                etype = ev.get("type")
                cnt = ev.get("count", 0) or 0
                if etype:
                    agg_counter[etype] += cnt
        top3 = agg_counter.most_common(3)
        if top3:
            # Format e.g. "SW_DISCONNECTED (1.2k), SW_BGP_NEIGHBOR_DOWN (340), ..."
            def _fmt_count(c):
                if c >= 1_000_000:
                    return f"{c/1_000_000:.1f}M"
                if c >= 1_000:
                    return f"{c/1_000:.1f}k"
                return str(c)
            top3_str = ", ".join(f"{format_event_label(t)} ({_fmt_count(c)})" for t, c in top3)
            portfolio_insights.append({
                "headline": f"Top 3 events in Critical orgs",
                "detail": top3_str,
                "subline": f"Aggregated across {n_crit} Critical org{'s' if n_crit != 1 else ''} · severity 3–5 only",
            })

    # Insight 3: % of orgs with CLI commits — surfaces operator behavior
    # at the portfolio level. "Commit via CLI" = at least one switch with
    # an out-of-template config commit in the last 7 days.
    orgs_with_drift = sum(
        1 for r in results
        if (r.get("drift") or {}).get("switches_with_drift", 0) > 0
    )
    if n > 0:
        pct_drift = (orgs_with_drift / n) * 100
        # Total drifted-switch count across all orgs (helps contextualize)
        total_drifted_switches = sum(
            (r.get("drift") or {}).get("switches_with_drift", 0) for r in results
        )
        portfolio_insights.append({
            "headline": f"{orgs_with_drift} of {n} orgs",
            "detail": f"committed config via CLI in the last 7 days",
            "subline": f"{pct_drift:.0f}% of portfolio · {total_drifted_switches} switch{'es' if total_drifted_switches != 1 else ''} drifted",
        })

    # Build insights HTML — produced before f-string injection so we can
    # render an arbitrary number of cards without complex template logic.
    if portfolio_insights:
        insights_cards = []
        for ins in portfolio_insights:
            insights_cards.append(
                f'<div class="insight-card">'
                f'<div class="insight-headline">{_html.escape(ins["headline"])}</div>'
                f'<div class="insight-detail">{_html.escape(ins["detail"])}</div>'
                f'<div class="insight-subline">{_html.escape(ins["subline"])}</div>'
                f'</div>'
            )
        insights_html = (
            f'<div class="insights-panel">'
            f'<div class="insights-header">'
            f'<span class="insights-title">Portfolio insights</span>'
            f'<span class="insights-meta">across all {n} orgs</span>'
            f'</div>'
            f'<div class="insights-grid">{"".join(insights_cards)}</div>'
            f'</div>'
        )
    else:
        insights_html = ""

    # ── Portfolio patterns ───────────────────────────────────────────────
    # Audience: PM / Engineering, not Field / TAM.
    # Question answered: "across the whole portfolio, what problem patterns
    # affect a meaningful percentage of customers and warrant a product
    # investment instead of per-customer outreach?"
    #
    # Two sections, each surfacing patterns with prevalence:
    #   1. Events — which event types fire in >=N% of orgs?
    #   2. Best-practice gaps — which BP metrics have systemic coverage gaps?
    #
    # Each finding includes an opinionated "PM framing" line (clearly marked
    # as one possible read, not a directive). The framing is what bridges
    # raw data into a roadmap conversation.
    #
    # Statistical caveat: prevalence percentages are reliable above ~50 orgs.
    # We render the panel regardless of N but include a "based on N orgs"
    # disclaimer when N < 50 so readers don't over-interpret small samples.
    patterns_panels = []

    # ── Section 1: Event prevalence across orgs ──
    # For each event type that appears in any org's top_events, count how
    # many orgs see it with non-trivial volume. Threshold of >=50 events
    # filters out noise; a single occurrence of an event in one org isn't
    # a pattern.
    EVENT_PREVALENCE_MIN_COUNT = 20
    event_org_counts = {}  # event_type -> count of orgs seeing >= MIN_COUNT of it
    for r in results:
        esd = r.get("events_score_detail") or {}
        for e in (esd.get("top_events") or []):
            if not isinstance(e, dict):
                continue
            etype = e.get("type")
            count = e.get("count") or 0
            if etype and count >= EVENT_PREVALENCE_MIN_COUNT:
                event_org_counts[etype] = event_org_counts.get(etype, 0) + 1
    # Rank by prevalence; take top 5
    event_top = sorted(event_org_counts.items(), key=lambda kv: kv[1], reverse=True)[:5]

    # PM framings for event types — keyed off our existing EVENT_GUIDANCE
    # vocabulary but rewritten for a product/eng audience. The framing
    # suggests an investment direction; it doesn't prescribe one.
    EVENT_PM_FRAMING = {
        "SW_DISCONNECTED":
            "Marvis action candidate: auto-correlate disconnect bursts with "
            "upstream link / PoE / power events to root-cause without operator action.",
        "SW_LACPD_TIMEOUT":
            "Marvis action candidate: detect partner-side LACP rate mismatch "
            "(this side fast, partner slow) and surface as a one-click fix.",
        "SW_LACP_RX_STALE":
            "Engineering: review LACP timeout defaults — stale-RX firing across "
            "many orgs may indicate the default thresholds are too aggressive "
            "for typical campus topology.",
        "SW_PORT_STORM_CONTROL":
            "Onboarding default: storm-control firing across many orgs is a "
            "GOOD signal it's protecting them — but consider tuning the default "
            "thresholds based on the observed flood rates seen in the field.",
        "SW_OSPF_NEIGHBOR_DOWN":
            "Marvis action candidate: detect OSPF flap patterns and correlate "
            "with link errors / MTU mismatches to root-cause faster.",
        "SW_OSPF_NEIGHBOR_ADJACENCY_FAILED":
            "Onboarding default / Marvis action: surface OSPF config mismatches "
            "(area, timers, auth, MTU) at adjacency failure time with a diff view.",
        "SW_BGP_NEIGHBOR_DOWN":
            "Marvis action candidate: BGP drops in customer underlays / EVPN "
            "fabrics are a structural pain point; faster root-cause via timer / "
            "auth / route-policy inspection at flap time.",
        "SW_BFD_SESSION_DISCONNECTED":
            "Engineering: investigate BFD default timers in customer-facing "
            "templates — frequent firing across orgs suggests defaults may be "
            "too aggressive for typical link quality.",
        "SW_RADIUS_SERVER_UNRESPONSIVE":
            "Onboarding / docs: this is almost always a customer infra issue, "
            "but if it fires often, our RADIUS troubleshooting flow could be "
            "more discoverable and faster.",
        "SW_RESTARTED":
            "Engineering: cluster restarts by Junos version and hardware model "
            "to identify panic patterns worth a targeted release-notes call-out "
            "or upgrade nudge.",
        "SW_VC_PORT_DOWN":
            "Engineering: prevalence of VC fabric port flapping may indicate "
            "default fabric link quality assumptions; worth examining optic "
            "compatibility matrix or VC fabric link defaults.",
        "SW_VC_MASTER_CHANGED":
            "Marvis action candidate: VC master changes that aren't planned "
            "operator actions are worth surfacing as a Marvis Action with "
            "root-cause attribution (which member, what fault).",
        "SW_IP_CONFLICT":
            "Marvis action candidate: surface duplicate IPs with both MACs "
            "and the source ports — operators spend real time tracing these "
            "manually today.",
        "SW_ROGUE_DHCP_SERVER_DETECTED":
            "Onboarding: ensure DHCP snooping is enabled by default in our "
            "standard switch templates — rogue DHCP firing in many orgs suggests "
            "the protection isn't always on.",
        "SW_EVPN_DUPLICATE_MAC":
            "Engineering: pre-May-2025 fabrics need manual duplicate-mac-detection "
            "tuning. Auto-push the tuned config (threshold 10, window 20, recovery 5) "
            "to existing fabrics as a one-time correction.",
        "SW_DDOS_PROTOCOL_VIOLATION_SET":
            "Engineering: examine DDoS policer defaults — frequent firing may "
            "indicate defaults are too sensitive, OR may indicate widespread "
            "control-plane misuse worth a security advisory.",
        "SW_TIME_OUT_OF_SYNC_DETECTED":
            "Engineering: clock drift breaks Mist cloud stats sync. If this is "
            "firing widely, NTP configuration in our templates is worth a review.",
        "SW_UPGRADE_FAILED":
            "Engineering / Release: cluster upgrade failures by Junos version to "
            "find regression patterns; widespread failure modes may warrant a "
            "release hold or staged-rollout policy change.",
        "SW_LLDP_DUPLICATE_CHASSIS_DETECTED":
            "RMA workflow: post-RMA cleanup gap is common. Bake LLDP chassis-ID "
            "reset into the RMA staging process so replacements don't ship with "
            "stale identifiers.",
        "SW_NON_DHCP_CLIENT_DETECTED":
            "Onboarding: if ARP inspection is firing widely, customers are "
            "running statically-configured infra without DHCP snooping bindings — "
            "consider an onboarding step to flag and bind these.",
        "SW_EVPN_CORE_ISOLATED":
            "Engineering: core isolation events that don't correspond to planned "
            "maintenance are worth root-causing — fiber, optic, or BGP defaults.",
    }
    if event_top and n > 0:
        cards = []
        for etype, org_count in event_top:
            pct = 100 * org_count / n
            framing = EVENT_PM_FRAMING.get(etype,
                "Worth investigating: this event fires at material volume in "
                "multiple orgs — possible Marvis action or onboarding-default candidate.")
            cards.append(
                f'<div class="pp-card">'
                f'<div class="pp-card-head">'
                f'<span class="pp-event-name">{_html.escape(format_event_label(etype))}</span>'
                f'<span class="pp-stat">{org_count}/{n} orgs · {pct:.0f}%</span>'
                f'</div>'
                f'<div class="pp-framing"><span class="pp-framing-label">PM read:</span> '
                f'{_html.escape(framing)}</div>'
                f'</div>'
            )
        patterns_panels.append(
            f'<div class="pp-section">'
            f'<div class="pp-section-title">📡 Event types affecting multiple customers</div>'
            f'<div class="pp-section-sub">Events firing ≥{EVENT_PREVALENCE_MIN_COUNT} times '
            f'within an org count as "affecting" that org. Top 5 by org-count below.</div>'
            f'<div class="pp-cards">{"".join(cards)}</div>'
            f'</div>'
        )

    # ── Section 2: Systemic best-practice gaps ──
    # For each BP metric, what % of orgs are below the "low coverage"
    # threshold? Different from the existing per-org talking points: this
    # asks "is this gap so widespread that it's a default-changing
    # conversation, not a per-customer one?"
    bp_metrics = [
        ("storm_pct",      "Storm control",      50,
            "Onboarding default change: enable storm-control in the standard "
            "switch template. Prevalent gap suggests it's not on by default in onboarding."),
        ("bpdu_pct",       "BPDU guard",         50,
            "Onboarding default change: enable BPDU guard on access port profiles "
            "in the standard template. Risk is too high to leave to manual."),
        ("protect_re_pct", "Protect-RE",         50,
            "Onboarding default change: Protect-RE is defensive-only with no traffic "
            "impact. Enabling by default is a no-cost portfolio-wide improvement."),
        ("firmware_pct",   "Firmware baseline",  70,
            "Engineering: firmware lag is widespread. Worth a more aggressive "
            "'Suggested version' nudge in Mist UI or a phased auto-upgrade option."),
        ("vmac_pct",       "VC virtual MAC",     50,
            "Product feature: bulk convert-to-virtual-device-ID across legacy VCs "
            "would benefit a significant slice of the portfolio."),
        ("vc_preprov_pct", "VC pre-provisioning", 70,
            "Onboarding: pre-provisioning during VC onboarding should be the default flow, "
            "not an opt-in step."),
    ]
    bp_cards = []
    for field, label, threshold, framing in bp_metrics:
        below = 0
        considered = 0
        for r in results:
            bp = r.get("best_practice") or {}
            v = bp.get(field)
            if v is None:
                continue
            considered += 1
            if v < threshold:
                below += 1
        if considered == 0 or below == 0:
            continue
        pct = 100 * below / considered
        # Only surface if a material fraction is affected — 20%+ feels like
        # "worth raising"; below that it's a per-org conversation.
        if pct < 20:
            continue
        bp_cards.append(
            f'<div class="pp-card">'
            f'<div class="pp-card-head">'
            f'<span class="pp-event-name">{_html.escape(label)} '
            f'<span class="pp-bp-threshold">(coverage &lt; {threshold}%)</span></span>'
            f'<span class="pp-stat">{below}/{considered} orgs · {pct:.0f}%</span>'
            f'</div>'
            f'<div class="pp-framing"><span class="pp-framing-label">PM read:</span> '
            f'{_html.escape(framing)}</div>'
            f'</div>'
        )
    if bp_cards:
        patterns_panels.append(
            f'<div class="pp-section">'
            f'<div class="pp-section-title">⚙️ Systemic best-practice gaps</div>'
            f'<div class="pp-section-sub">Best-practice coverage gaps affecting '
            f'≥20% of the portfolio — likely candidates for onboarding-default '
            f'changes or product features rather than per-customer outreach.</div>'
            f'<div class="pp-cards">{"".join(bp_cards)}</div>'
            f'</div>'
        )

    # ── Assemble final panel ──
    # If no sections fired (e.g. tiny portfolio with no patterns yet), show
    # a friendly empty state rather than nothing.
    sample_note = (f'<div class="pp-sample-note">Based on {n} orgs. Patterns are '
                   f'most reliable above ~50 orgs; treat smaller-sample patterns as '
                   f'directional.</div>') if n < 50 else ""
    if patterns_panels:
        patterns_html = (
            f'<div class="patterns-panel">'
            f'<div class="patterns-header">'
            f'<span class="patterns-title">Portfolio patterns</span>'
            f'<span class="patterns-meta">signals for product / engineering</span>'
            f'</div>'
            f'{sample_note}'
            f'{"".join(patterns_panels)}'
            f'</div>'
        )
    else:
        patterns_html = ""

    # ── HTML ─────────────────────────────────────────────────────────────
    rows_json     = json.dumps(rows_data)
    sidebar_json  = json.dumps(sidebar_map)
    handoff_json  = json.dumps(handoff_raw_map)
    # WEIGHTS is the canonical composite-score formula. JS uses it when an
    # SLE exclusion is applied to recompute the org's composite/bucket; if
    # we hardcode these in JS, the two formulas drift. Single source of truth.
    weights_json  = json.dumps(WEIGHTS)

    # Cloud filter pills — dynamically generated from the actual clouds in
    # this run. Skipped when there's only one cloud (no point filtering by
    # the only value). For combined multi-cloud renders, the pills appear
    # automatically without extra config.
    clouds_in_run = []
    seen_clouds = set()
    for row in rows_data:
        c = row.get("cloud") or "unknown"
        if c not in seen_clouds:
            seen_clouds.add(c)
            clouds_in_run.append(c)
    clouds_in_run.sort()
    if len(clouds_in_run) > 1:
        cloud_pills_html = "".join(
            f'<span class="cloud-pill active cp-{_html.escape(c)}" data-cloud="{_html.escape(c)}">'
            f'<span class="bucket-check"></span>{_html.escape(c)}</span>'
            for c in clouds_in_run
        )
        cloud_filter_section = (
            '<div class="fa-section">'
            '<div class="fa-section-label">Cloud</div>'
            f'<div class="bucket-toggles">{cloud_pills_html}</div>'
            '</div>'
        )
    else:
        cloud_filter_section = ""
    # Conditional Cloud column — present only when there's more than one
    # cloud in the run. Drops the column entirely in single-cloud renders
    # so the table doesn't get a column with a single repeated value.
    if len(clouds_in_run) > 1:
        cloud_header_html = '<th data-sort="cloud">Cloud <span class="arrow"></span></th>'
        show_cloud_col = "true"
    else:
        cloud_header_html = ""
        show_cloud_col = "false"
    clouds_json = json.dumps(clouds_in_run)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Customer Health Watchdog</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
/* ── Design tokens (shadcn/Linear-style with HPE accent) ──────────── */
:root {{
  /* Neutral scale */
  --neutral-0: #ffffff;
  --neutral-50: #fafafa;
  --neutral-100: #f4f4f5;
  --neutral-200: #e4e4e7;
  --neutral-300: #d4d4d8;
  --neutral-400: #a1a1aa;
  --neutral-500: #71717a;
  --neutral-600: #52525b;
  --neutral-700: #3f3f46;
  --neutral-800: #27272a;
  --neutral-900: #18181b;
  --neutral-950: #09090b;

  /* HPE brand accent */
  --hpe-green: #01A982;
  --hpe-green-50: #e6f7f2;
  --hpe-green-100: #b3e8d9;
  --hpe-green-700: #008269;

  /* Semantic accents */
  --red-50: #fef2f2;   --red-100: #fee2e2;   --red-500: #ef4444;   --red-600: #dc2626;   --red-700: #b91c1c;
  --amber-50: #fffbeb; --amber-100: #fef3c7; --amber-500: #f59e0b; --amber-600: #d97706; --amber-700: #b45309;
  --green-50: #f0fdf4; --green-100: #dcfce7; --green-500: #22c55e; --green-600: #16a34a; --green-700: #15803d;
  --blue-50: #eff6ff;  --blue-100: #dbeafe;  --blue-500: #3b82f6;  --blue-600: #2563eb;

  --r-sm: 4px; --r-md: 6px; --r-lg: 8px; --r-xl: 12px;
  --shadow-xs: 0 1px 2px 0 rgb(0 0 0 / 0.05);
  --shadow-sm: 0 1px 3px 0 rgb(0 0 0 / 0.08), 0 1px 2px -1px rgb(0 0 0 / 0.06);
  --shadow-md: 0 4px 6px -1px rgb(0 0 0 / 0.08), 0 2px 4px -2px rgb(0 0 0 / 0.05);
}}

* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; font-feature-settings: 'cv11', 'ss01'; background: var(--neutral-50); color: var(--neutral-900); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale; }}
body {{ overflow-x: hidden; }}

/* Top bar — clean white chrome with HPE logo + green accent strip */
.topbar {{ background: var(--neutral-0); color: var(--neutral-700); padding: 0 24px; display: flex; align-items: center; gap: 20px; border-bottom: 1px solid var(--neutral-200); height: 56px; position: relative; }}
.topbar::after {{ content: ''; position: absolute; left: 0; right: 0; bottom: -1px; height: 2px; background: var(--hpe-green); opacity: 0; }}  /* reserved — currently invisible */
.topbar .brand {{ display: flex; align-items: center; gap: 12px; }}
.topbar .brand img {{ height: 22px; width: auto; display: block; }}
.topbar .brand-divider {{ width: 1px; height: 20px; background: var(--neutral-200); }}
.topbar h1 {{ margin: 0; font-size: 14px; font-weight: 600; color: var(--neutral-900); letter-spacing: -0.01em; }}
.topbar .env-badge {{ padding: 2px 8px; background: var(--neutral-100); color: var(--neutral-600); border-radius: var(--r-sm); font-size: 11px; font-weight: 500; border: 1px solid var(--neutral-200); }}
.topbar .stats {{ display: flex; gap: 18px; font-size: 12px; color: var(--neutral-500); margin-left: auto; align-items: center; }}
.topbar .stats strong {{ color: var(--neutral-700); font-weight: 600; }}
.topbar .stats .crit-num {{ color: var(--red-600); }}
.topbar .stats .watch-num {{ color: var(--amber-600); }}
.topbar .stats .healthy-num {{ color: var(--green-600); }}
.topbar .stats .sep {{ color: var(--neutral-300); }}
.topbar .ts {{ font-size: 11px; color: var(--neutral-400); }}

/* Layout — collapsible left filter sidebar + content + right detail sidebar */
.main {{ display: flex; min-height: calc(100vh - 50px); transition: padding-right 0.25s ease; }}
.main.sb-open {{ padding-right: 480px; }}
.content {{ flex: 1; padding: 20px 24px; min-width: 0; }}

/* Left filter sidebar */
.filter-aside {{ flex: 0 0 280px; background: #fff; border-right: 1px solid #e5e7eb; transition: flex-basis 0.22s ease, padding 0.22s ease; overflow: hidden; position: relative; }}
.filter-aside.collapsed {{ flex: 0 0 44px; }}
.filter-aside .fa-toggle {{ position: absolute; top: 10px; right: 8px; width: 28px; height: 28px; background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 6px; cursor: pointer; font-size: 14px; color: #4b5563; line-height: 1; padding: 0; display: flex; align-items: center; justify-content: center; z-index: 5; }}
.filter-aside .fa-toggle:hover {{ background: #e5e7eb; color: #111827; }}
.filter-aside .fa-inner {{ padding: 16px 18px; opacity: 1; transition: opacity 0.18s ease; }}
.filter-aside.collapsed .fa-inner {{ opacity: 0; pointer-events: none; }}
.filter-aside.collapsed .fa-collapsed-label {{ display: block; }}
.fa-collapsed-label {{ display: none; position: absolute; top: 130px; left: 16px; transform: rotate(-90deg); transform-origin: top left; font-size: 11px; font-weight: 700; color: #6b7280; text-transform: uppercase; letter-spacing: 0.08em; white-space: nowrap; cursor: pointer; user-select: none; }}
.fa-collapsed-label:hover {{ color: #111827; }}

.fa-header {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; padding-right: 36px; }}
.fa-title {{ font-size: 13px; font-weight: 700; color: #374151; text-transform: uppercase; letter-spacing: 0.04em; margin: 0; }}
.fa-active-count {{ background: #dbeafe; color: #1e40af; font-size: 10px; font-weight: 700; padding: 2px 7px; border-radius: 10px; }}
.fa-active-count.zero {{ background: #f3f4f6; color: #9ca3af; }}

.fa-section {{ margin-bottom: 18px; }}
.fa-section:last-child {{ margin-bottom: 0; }}
.fa-section-label {{ font-size: 10px; font-weight: 700; color: #9ca3af; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 7px; }}
.fa-row {{ margin-bottom: 8px; }}

.search-box {{ width: 100%; padding: 7px 10px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 13px; box-sizing: border-box; }}
.search-box:focus {{ outline: 2px solid #3b82f6; outline-offset: -1px; border-color: #3b82f6; }}

.thresh-grid {{ display: flex; flex-direction: column; gap: 10px; }}
.thresh {{ display: grid; grid-template-columns: 76px 22px 50px 1fr; align-items: center; gap: 6px; }}
.thresh-label {{ font-size: 12px; color: #374151; font-weight: 500; }}
.thresh-op {{ font-size: 11px; padding: 2px 4px; background: #f3f4f6; border-radius: 4px; color: #6b7280; text-align: center; }}
.thresh-input {{ width: 100%; padding: 3px 5px; border: 1px solid #d1d5db; border-radius: 4px; font-size: 12px; text-align: right; box-sizing: border-box; }}
.thresh-slider {{ width: 100%; min-width: 0; accent-color: #3b82f6; }}
.thresh.modified .thresh-label {{ color: #1e40af; font-weight: 600; }}
.thresh.modified .thresh-input {{ border-color: #93c5fd; background: #eff6ff; }}

.bucket-toggles {{ display: flex; flex-direction: column; gap: 5px; }}
.bucket-pill {{ padding: 6px 10px; border-radius: var(--r-md); font-size: 12px; font-weight: 500; cursor: pointer; user-select: none; border: 1px solid var(--neutral-200); background: var(--neutral-0); color: var(--neutral-700); transition: all 0.1s; text-align: left; display: flex; align-items: center; gap: 6px; }}
.bucket-pill:hover {{ background: var(--neutral-50); }}
.bucket-pill.active.bp-c {{ background: var(--red-50);   color: var(--red-700);   border-color: var(--red-100); }}
.bucket-pill.active.bp-w {{ background: var(--amber-50); color: var(--amber-700); border-color: var(--amber-100); }}
.bucket-pill.active.bp-h {{ background: var(--green-50); color: var(--green-700); border-color: var(--green-100); }}
.bucket-pill.inactive {{ background: var(--neutral-0); color: var(--neutral-500); border-color: var(--neutral-200); }}
.bucket-pill .bucket-check {{ display: inline-flex; width: 12px; align-items: center; justify-content: center; font-size: 10px; line-height: 1; }}
.bucket-pill.inactive .bucket-check::before {{ content: ''; }}
.bucket-pill.active .bucket-check::before {{ content: '✓'; }}

.fa-footer {{ display: flex; gap: 8px; padding-top: 12px; border-top: 1px solid var(--neutral-200); margin-top: 4px; }}
.reset-btn {{ flex: 1; padding: 7px 10px; border: 1px solid var(--neutral-200); background: var(--neutral-0); color: var(--neutral-700); border-radius: var(--r-md); font-size: 12px; cursor: pointer; font-weight: 500; }}
.reset-btn:hover {{ background: #f3f4f6; }}

.match-count {{ font-size: 13px; color: #374151; font-weight: 600; padding: 0 0 12px 0; }}
.match-count .muted {{ color: #9ca3af; font-weight: 400; }}

/* View tabs — switches main content area between Portfolio and Patterns
   views. Same chassis style as the sidebar's tabs for visual consistency
   (Talking points / Diagnostics). */
.view-tabs {{ display: flex; gap: 0; margin-bottom: 16px; border-bottom: 1px solid var(--neutral-200); }}
.view-tab {{ background: transparent; border: none; padding: 10px 16px; font-size: 13px; font-weight: 600; color: var(--neutral-500); cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -1px; transition: color 0.08s, border-color 0.08s; font-family: inherit; }}
.view-tab:hover {{ color: var(--neutral-700); }}
.view-tab.active {{ color: #6366f1; border-bottom-color: #6366f1; }}
.view-pane {{ display: none; }}
.view-pane.active {{ display: block; }}

/* KPI tile row — overview at the top of main. Tiles are clickable
   filter presets: each one corresponds to a specific filter state.
   Clicking sets the filter state; clicking an already-active tile clears
   it. The .active-preset class is toggled by JS to mark which tile (if
   any) matches the current filter state. */
.kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }}
.kpi-tile {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-lg); padding: 14px 18px; cursor: pointer; transition: border-color 0.08s, box-shadow 0.08s, background 0.08s; user-select: none; }}
.kpi-tile:hover {{ border-color: var(--neutral-300); background: var(--neutral-50); }}
.kpi-tile.active-preset {{ border-color: var(--hpe-green); border-width: 2px; padding: 13px 17px; box-shadow: 0 0 0 2px var(--hpe-green-50); }}
.kpi-label {{ font-size: 11px; font-weight: 600; color: var(--neutral-500); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 6px; }}
.kpi-value {{ font-size: 28px; font-weight: 600; color: var(--neutral-900); letter-spacing: -0.02em; line-height: 1; font-feature-settings: 'tnum'; }}
.kpi-tile.alert .kpi-value {{ color: var(--red-600); }}
.kpi-tile.warn  .kpi-value {{ color: var(--amber-600); }}
.kpi-tile.good  .kpi-value {{ color: var(--green-600); }}
.kpi-tile.silent .kpi-value {{ color: var(--neutral-900); }}
.kpi-meta {{ font-size: 11px; color: var(--neutral-500); margin-top: 4px; }}

/* Portfolio Insights panel — surfaces cross-org patterns */
.insights-panel {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-lg); padding: 16px 20px; margin-bottom: 16px; }}
.insights-header {{ display: flex; align-items: baseline; gap: 12px; margin-bottom: 12px; }}
.insights-title {{ font-size: 14px; font-weight: 600; color: var(--neutral-900); letter-spacing: -0.01em; }}
.insights-meta {{ font-size: 12px; color: var(--neutral-500); }}
.insights-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }}
.insight-card {{ background: var(--neutral-50); border: 1px solid var(--neutral-200); border-left: 3px solid var(--hpe-green); border-radius: var(--r-md); padding: 12px 14px; }}
.insight-headline {{ font-size: 18px; font-weight: 700; color: var(--neutral-900); letter-spacing: -0.02em; line-height: 1.15; margin-bottom: 4px; font-feature-settings: 'tnum'; }}
.insight-detail {{ font-size: 12px; color: var(--neutral-700); line-height: 1.4; margin-bottom: 6px; }}
.insight-subline {{ font-size: 11px; color: var(--neutral-500); }}

/* Portfolio patterns panel — PM / Engineering audience. Visually distinct
   from the Portfolio insights panel above it (different border color, denser
   card layout) so the two sections read as separate purposes. */
.patterns-panel {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-left: 4px solid #6366f1; border-radius: var(--r-lg); padding: 16px 20px; margin-bottom: 16px; }}
.patterns-header {{ display: flex; align-items: baseline; gap: 12px; margin-bottom: 4px; }}
.patterns-title {{ font-size: 14px; font-weight: 600; color: var(--neutral-900); }}
.patterns-meta {{ font-size: 12px; color: var(--neutral-500); font-style: italic; }}
.pp-sample-note {{ font-size: 11px; color: var(--amber-700); background: var(--amber-50); border: 1px solid var(--amber-100); border-radius: var(--r-md); padding: 6px 10px; margin: 8px 0 12px; }}
.pp-section {{ margin-top: 14px; }}
.pp-section-title {{ font-size: 13px; font-weight: 600; color: var(--neutral-900); margin-bottom: 4px; }}
.pp-section-sub {{ font-size: 11px; color: var(--neutral-500); margin-bottom: 10px; line-height: 1.4; }}
.pp-cards {{ display: grid; grid-template-columns: 1fr; gap: 8px; }}
.pp-card {{ background: var(--neutral-50); border: 1px solid var(--neutral-200); border-radius: var(--r-md); padding: 10px 14px; }}
.pp-card-head {{ display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin-bottom: 6px; flex-wrap: wrap; }}
.pp-event-name {{ font-size: 13px; font-weight: 600; color: var(--neutral-900); font-family: 'JetBrains Mono', monospace; }}
.pp-classifier {{ color: #6366f1; font-weight: 600; }}
.pp-bp-threshold {{ font-size: 11px; font-weight: 400; color: var(--neutral-500); font-family: inherit; }}
.pp-stat {{ font-size: 12px; color: var(--neutral-600); font-feature-settings: 'tnum'; white-space: nowrap; }}
.pp-framing {{ font-size: 12px; color: var(--neutral-700); line-height: 1.45; }}
.pp-framing-label {{ font-size: 10px; font-weight: 700; color: #6366f1; text-transform: uppercase; letter-spacing: 0.05em; margin-right: 6px; }}

/* Annotation header buttons */
.annot-actions {{ display: flex; align-items: center; gap: 8px; }}
.annot-btn {{ font: inherit; font-size: 12px; padding: 6px 10px; background: var(--neutral-0); color: var(--neutral-700); border: 1px solid var(--neutral-200); border-radius: var(--r-md); cursor: pointer; transition: all 0.1s; }}
.annot-btn:hover {{ background: var(--neutral-50); border-color: var(--neutral-300); color: var(--neutral-900); }}
.annot-count {{ font-size: 11px; color: var(--neutral-500); margin-left: 4px; }}

/* Export dropdown */
.export-dropdown {{ position: relative; }}
.export-toggle.open {{ background: var(--neutral-100); border-color: var(--neutral-300); }}
.export-menu {{ display: none; position: absolute; top: calc(100% + 4px); right: 0; min-width: 240px; background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-md); box-shadow: 0 4px 12px rgba(0,0,0,0.08); z-index: 100; padding: 4px; }}
.export-menu.open {{ display: block; }}
.export-menu-item {{ display: flex; flex-direction: column; align-items: flex-start; width: 100%; padding: 8px 10px; background: transparent; border: none; border-radius: 4px; cursor: pointer; text-align: left; font: inherit; font-size: 13px; font-weight: 500; color: var(--neutral-900); }}
.export-menu-item:hover {{ background: var(--neutral-50); }}
.export-menu-meta {{ font-size: 11px; font-weight: 400; color: var(--neutral-500); margin-top: 2px; }}
.export-menu-count {{ font-size: 11px; font-weight: 400; color: var(--neutral-500); }}

/* Status filter pills — mirror silence-pill chassis */
.status-pill {{ padding: 6px 10px; border-radius: var(--r-md); font-size: 12px; font-weight: 500; cursor: pointer; user-select: none; border: 1px solid var(--neutral-200); background: var(--neutral-0); color: var(--neutral-700); transition: all 0.1s; display: flex; align-items: center; gap: 6px; }}
.status-pill:hover {{ background: var(--neutral-50); }}
.status-pill.active.sx-untriaged   {{ background: var(--neutral-100); color: var(--neutral-700); border-color: var(--neutral-200); }}
.status-pill.active.sx-contacted   {{ background: #dbeafe; color: #1e40af; border-color: #93c5fd; }}
.status-pill.active.sx-in_progress {{ background: var(--amber-50); color: var(--amber-700); border-color: var(--amber-100); }}
.status-pill.active.sx-resolved    {{ background: var(--green-50); color: var(--green-700); border-color: var(--green-100); }}
.status-pill.active.sx-ignore      {{ background: var(--neutral-0); color: var(--neutral-400); border-color: var(--neutral-200); }}
.status-pill.inactive {{ background: var(--neutral-0); color: var(--neutral-500); border-color: var(--neutral-200); }}
.status-pill .bucket-check {{ display: inline-flex; width: 12px; align-items: center; justify-content: center; font-size: 10px; line-height: 1; }}
.status-pill.inactive .bucket-check::before {{ content: ''; }}
.status-pill.active .bucket-check::before {{ content: '✓'; }}

/* Cloud filter pills — same chassis as status-pill, neutral palette so the
   value (global01, eu, etc.) is the visible content, not the color. */
.cloud-pill {{ padding: 6px 10px; border-radius: var(--r-md); font-size: 12px; font-weight: 500; cursor: pointer; user-select: none; border: 1px solid var(--neutral-200); background: var(--neutral-0); color: var(--neutral-700); transition: all 0.1s; display: flex; align-items: center; gap: 6px; font-family: 'JetBrains Mono', monospace; }}
.cloud-pill:hover {{ background: var(--neutral-50); }}
.cloud-pill.active {{ background: var(--neutral-100); color: var(--neutral-900); border-color: var(--neutral-300); }}
.cloud-pill.inactive {{ background: var(--neutral-0); color: var(--neutral-500); border-color: var(--neutral-200); }}
.cloud-pill .bucket-check {{ display: inline-flex; width: 12px; align-items: center; justify-content: center; font-size: 10px; line-height: 1; }}
.cloud-pill.inactive .bucket-check::before {{ content: ''; }}
.cloud-pill.active .bucket-check::before {{ content: '✓'; }}

/* Cloud chip on org rows — a quiet, monospace label */
.row-cloud-chip {{ display: inline-block; padding: 1px 6px; font-size: 10px; font-weight: 500; border-radius: 3px; background: var(--neutral-100); color: var(--neutral-600); font-family: 'JetBrains Mono', monospace; vertical-align: 1px; }}

/* Inline status chip on org rows */
.row-status-chip {{ display: inline-block; padding: 1px 6px; font-size: 10px; font-weight: 600; border-radius: 3px; margin-right: 6px; vertical-align: 1px; text-transform: uppercase; letter-spacing: 0.04em; }}
.row-status-chip.rs-untriaged   {{ display: none; }} /* don't show "untriaged" — that's the default state */
.row-status-chip.rs-contacted   {{ background: #dbeafe; color: #1e40af; }}
.row-status-chip.rs-in_progress {{ background: var(--amber-50); color: var(--amber-700); }}
.row-status-chip.rs-resolved    {{ background: var(--green-50); color: var(--green-700); }}
.row-status-chip.rs-ignore      {{ background: var(--neutral-100); color: var(--neutral-500); }}
/* Ignored rows: subtle visual dim */
tr.row-ignore td {{ opacity: 0.5; }}
tr.row-ignore .org-cell {{ text-decoration: line-through; text-decoration-color: var(--neutral-400); }}

/* Sidebar annotation section — lives inside the handoff panel */
.annot-section {{ background: var(--neutral-0); border-bottom: 1px solid var(--neutral-200); padding: 12px 14px; }}
.annot-mount:empty {{ display: none; }}
.annot-row {{ display: flex; gap: 8px; margin-bottom: 8px; align-items: center; }}
.annot-row:last-child {{ margin-bottom: 0; }}
.annot-label {{ font-size: 11px; color: var(--neutral-500); font-weight: 500; min-width: 70px; }}
.annot-input, .annot-select {{ flex: 1; font: inherit; font-size: 12px; padding: 5px 8px; border: 1px solid var(--neutral-200); border-radius: var(--r-md); background: var(--neutral-0); color: var(--neutral-900); }}
.annot-input:focus, .annot-select:focus {{ outline: none; border-color: var(--hpe-green); }}
.annot-textarea {{ width: 100%; min-height: 70px; font: inherit; font-size: 12px; padding: 6px 8px; border: 1px solid var(--neutral-200); border-radius: var(--r-md); background: var(--neutral-0); color: var(--neutral-900); resize: vertical; }}
.annot-textarea:focus {{ outline: none; border-color: var(--hpe-green); }}
.annot-meta {{ font-size: 10px; color: var(--neutral-400); margin-top: 6px; }}
.annot-clear {{ font-size: 11px; color: var(--neutral-500); background: transparent; border: none; cursor: pointer; padding: 0; margin-left: auto; }}
.annot-clear:hover {{ color: var(--red-600); text-decoration: underline; }}

/* Histogram */
.hist {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-lg); padding: 16px 20px; margin-bottom: 16px; }}
.hist-title {{ font-size: 14px; color: var(--neutral-900); font-weight: 600; margin-bottom: 12px; letter-spacing: -0.01em; }}
.hist-svg {{ display: block; width: 100%; height: 90px; }}
.hist-bar {{ cursor: pointer; transition: opacity 0.1s; }}
.hist-bar:hover {{ opacity: 0.75; }}
.hist-label {{ font-size: 10px; fill: var(--neutral-400); text-anchor: middle; font-feature-settings: 'tnum'; }}
.hist-count {{ font-size: 10px; fill: var(--neutral-700); text-anchor: middle; font-weight: 600; font-feature-settings: 'tnum'; }}

/* Org table */
.orgs {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-lg); overflow: hidden; }}
.orgs table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
.orgs thead {{ background: var(--neutral-50); border-bottom: 1px solid var(--neutral-200); }}
.orgs th {{ padding: 10px 16px; text-align: left; font-size: 11px; font-weight: 600; color: var(--neutral-600); text-transform: uppercase; letter-spacing: 0.04em; cursor: pointer; user-select: none; white-space: nowrap; }}
.orgs th:hover {{ background: var(--neutral-100); }}
.orgs th.num {{ text-align: right; }}
.orgs th .arrow {{ display: inline-block; width: 10px; color: var(--neutral-900); }}
.orgs td {{ padding: 12px 16px; border-bottom: 1px solid var(--neutral-100); font-size: 13px; vertical-align: middle; height: 49px; box-sizing: border-box; }}

/* Virtualized scroller — fixed-height wrapper so we can scroll a tall
   inner container without growing the page. Below ~12 viewport heights
   of rows, virtualization is a no-op; above it, only ~30 rows render
   at a time and we recycle on scroll.

   Height tuning: 75vh works on a 1080p display showing ~14 rows at once.
   Smaller viewports show fewer rows; the scroller adapts because we read
   clientHeight at scroll time, not at render time. */
.orgs-scroll {{ max-height: 75vh; overflow-y: auto; position: relative; }}
/* Sticky header — must have opaque background to cover scrolling content. */
.orgs-scroll thead th {{ position: sticky; top: 0; z-index: 2; background: var(--neutral-50); }}
.orgs-spacer-top, .orgs-spacer-bot {{ display: block; }}
.orgs td.num {{ text-align: right; font-variant-numeric: tabular-nums; color: var(--neutral-700); }}
.orgs tbody tr {{ cursor: pointer; transition: background 0.05s; }}
.orgs tbody tr:hover {{ background: var(--neutral-50); }}
.orgs tbody tr.selected {{ background: var(--blue-50); }}
.orgs tbody tr.selected td {{ border-bottom-color: var(--blue-100); }}

.rank-cell {{ color: var(--neutral-400); font-variant-numeric: tabular-nums; font-size: 12px; }}
.org-cell {{ font-weight: 500; color: var(--neutral-900); }}
.org-cell .summary {{ display: block; font-weight: 400; color: var(--neutral-600); font-size: 12px; margin-top: 4px; line-height: 1.45; max-width: 540px; }}
.score-pill {{ display: inline-flex; align-items: center; justify-content: center; padding: 2px 10px; border-radius: var(--r-sm); font-weight: 600; font-size: 12px; min-width: 36px; font-variant-numeric: tabular-nums; }}
.worst-chip {{ display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: var(--r-sm); font-size: 11px; font-weight: 500; white-space: nowrap; }}
.worst-chip-val {{ font-variant-numeric: tabular-nums; font-weight: 700; opacity: 0.85; font-size: 10px; padding-left: 4px; border-left: 1px solid currentColor; padding-left: 5px; }}

/* Trend marks (used in row + sidebar) */
.trend-up    {{ color: var(--green-600); font-weight: 500; font-size: 12px; }}
.trend-down  {{ color: var(--red-600); font-weight: 500; font-size: 12px; }}
.trend-flat  {{ color: var(--neutral-400); font-size: 12px; }}
.trend-new   {{ color: var(--neutral-400); font-size: 11px; font-style: italic; }}

.empty {{ text-align: center; padding: 40px; color: var(--neutral-400); font-size: 14px; }}

/* Sidebar */
.sidebar {{ position: fixed; top: 0; right: -480px; width: 480px; height: 100vh; background: #fff; border-left: 1px solid #e5e7eb; box-shadow: -2px 0 8px rgba(0,0,0,0.04); transition: right 0.25s ease; overflow-y: auto; z-index: 100; }}
.sidebar.open {{ right: 0; }}
.sb-close {{ position: absolute; top: 12px; right: 12px; width: 32px; height: 32px; background: #f3f4f6; border: none; border-radius: 6px; cursor: pointer; font-size: 18px; color: #6b7280; line-height: 1; }}
.sb-close:hover {{ background: #e5e7eb; }}

.sb-content {{ padding: 24px 24px 40px; }}
.sb-header {{ margin-bottom: 16px; padding-right: 40px; }}
.sb-org-name {{ font-size: 20px; font-weight: 700; color: #111827; margin-bottom: 4px; word-break: break-word; }}
.sb-org-id {{ font-family: ui-monospace, 'SF Mono', Consolas, monospace; font-size: 11px; color: #9ca3af; }}

.sb-score {{ display: grid; grid-template-columns: auto 1fr auto; gap: 16px; align-items: center; padding: 14px 16px; background: #f9fafb; border-radius: 8px; margin-bottom: 16px; }}
.sb-score-num {{ font-size: 36px; font-weight: 700; line-height: 1; }}
.sb-score-meta {{ display: flex; flex-direction: column; gap: 4px; }}
.sb-bucket {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; align-self: flex-start; }}
.sb-bucket-h {{ background: #dcfce7; color: #166534; }}
.sb-bucket-w {{ background: #fef3c7; color: #92400e; }}
.sb-bucket-a {{ background: #ffedd5; color: #9a3412; }}
.sb-bucket-c {{ background: #fee2e2; color: #991b1b; }}
.sb-counts {{ font-size: 11px; color: #6b7280; text-align: right; }}

.narrative {{ background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 10px 12px; font-size: 13px; line-height: 1.5; color: #78350f; margin-bottom: 16px; }}

.sb-content h4 {{ font-size: 11px; font-weight: 600; color: var(--neutral-500); text-transform: uppercase; letter-spacing: 0.05em; margin: 20px 0 10px 0; }}
.sb-content p.muted {{ font-size: 13px; color: var(--neutral-600); margin: 0; }}

.sig-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; }}
.sig {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-radius: var(--r-md); padding: 10px 6px 8px 6px; text-align: center; position: relative; overflow: hidden; }}
.sig-l {{ font-size: 9px; color: var(--neutral-500); font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }}
.sig-v {{ font-size: 22px; font-weight: 700; margin-top: 4px; font-feature-settings: 'tnum'; letter-spacing: -0.02em; line-height: 1; }}
.sig-bar {{ height: 4px; background: var(--neutral-200); border-radius: 2px; margin-top: 8px; overflow: hidden; }}
.sig-bar > div {{ height: 100%; border-radius: 2px; }}

.chips {{ display: flex; flex-wrap: wrap; gap: 5px; }}
.chip {{ padding: 3px 8px; border-radius: var(--r-sm); font-size: 11px; font-weight: 500; border: 1px solid; }}
.chip-good {{ background: var(--green-50); color: var(--green-700); border-color: var(--green-100); }}
.chip-bad  {{ background: var(--red-50); color: var(--red-700); border-color: var(--red-100); }}

.drift-item {{ background: var(--neutral-0); border-left: 2px solid var(--red-500); border-radius: 0 var(--r-md) var(--r-md) 0; padding: 8px 12px; margin-bottom: 8px; }}

/* SLE drill-down */
.sle-summary {{ margin: 0 0 12px 0; }}
.sle-summary-meta {{ font-size: 11px; color: var(--neutral-500); }}
.sle-metrics {{ background: var(--neutral-50); border: 1px solid var(--neutral-200); border-radius: var(--r-md); padding: 10px 12px; margin-bottom: 12px; display: grid; gap: 8px; }}
.sle-metric {{ display: grid; grid-template-columns: 110px 1fr 44px; align-items: center; gap: 10px; font-size: 12px; }}
.sle-metric-name {{ color: var(--neutral-700); font-weight: 500; }}
/* Sidebar score-adjusted note — visible only when current org has SLE
   exclusions applied. Shows "adjusted from X" beneath the score number. */
.sb-score-adjusted-note {{ font-size: 11px; color: var(--cyan-700, #0e7490); font-style: italic; margin-top: 4px; grid-column: 1 / -1; }}
/* "(sparse)" caveat shown next to metric name when reporting coverage is
   below 5% of sites. Visually de-emphasized but readable; the title
   attribute gives the exact reporting count. */
.sle-metric-sparse {{ font-size: 10px; font-weight: 500; color: var(--amber-700); font-style: italic; margin-left: 4px; cursor: help; }}
.sle-metric-bar {{ height: 6px; background: var(--neutral-200); border-radius: 3px; overflow: hidden; }}
.sle-metric-bar > div {{ height: 100%; border-radius: 3px; }}
.sle-metric-val {{ text-align: right; font-feature-settings: 'tnum'; color: var(--neutral-900); font-weight: 600; font-size: 12px; }}
.sle-findings-header {{ font-size: 11px; font-weight: 600; color: var(--neutral-500); text-transform: uppercase; letter-spacing: 0.04em; margin: 4px 0 8px 0; }}
.sle-finding {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-left: 2px solid var(--amber-500); border-radius: 0 var(--r-md) var(--r-md) 0; padding: 8px 12px; margin-bottom: 6px; position: relative; }}
.sle-finding-name {{ font-size: 12px; font-weight: 500; color: var(--neutral-900); margin-bottom: 2px; padding-right: 70px; }}
.sle-finding-name code {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; background: var(--neutral-100); padding: 1px 5px; border-radius: 3px; color: var(--neutral-700); margin-right: 6px; }}
.sle-finding-val {{ font-size: 11px; color: var(--red-600); font-weight: 600; font-feature-settings: 'tnum'; }}
.sle-finding-meta {{ font-size: 11px; color: var(--neutral-500); padding-right: 70px; }}
.sle-finding-meta code {{ font-family: 'JetBrains Mono', monospace; background: var(--neutral-100); padding: 1px 4px; border-radius: 3px; color: var(--neutral-700); font-size: 10px; }}

/* Per-site Exclude button — user marks a site as not-counted in SLE score.
   Right-aligned on each finding row. Toggles to "Excluded — click to undo"
   when active, with the row visually de-emphasized. */
.sle-exclude-btn {{ position: absolute; right: 10px; top: 10px; font-size: 10px; padding: 3px 8px; background: var(--neutral-0); color: var(--neutral-600); border: 1px solid var(--neutral-300); border-radius: var(--r-sm); cursor: pointer; font-family: inherit; font-weight: 500; letter-spacing: 0.02em; transition: all 0.08s; }}
.sle-exclude-btn:hover {{ background: var(--neutral-100); color: var(--neutral-900); border-color: var(--neutral-400); }}
.sle-finding.sle-excluded {{ opacity: 0.45; border-left-color: var(--neutral-300); background: var(--neutral-50); }}
.sle-finding.sle-excluded .sle-finding-name,
.sle-finding.sle-excluded .sle-finding-meta {{ text-decoration: line-through; text-decoration-thickness: 1px; text-decoration-color: var(--neutral-400); }}
.sle-finding.sle-excluded .sle-exclude-btn {{ background: #ecfeff; color: #0891b2; border-color: #67e8f9; }}
.sle-finding.sle-excluded .sle-exclude-btn:hover {{ background: #cffafe; }}
/* The headline number line shows an adjusted score in parentheses when
   the user has excluded at least one site. Reads "Wired SLE — 12/100
   cells degraded (8/96 after 1 site excluded)". */
.sle-score-adjustment {{ font-size: 12px; font-weight: 400; color: var(--cyan-700, #0e7490); margin-left: 8px; font-feature-settings: 'tnum'; }}
.sle-exclusion-note {{ display: inline-block; margin-left: 8px; color: var(--cyan-700, #0e7490); font-style: italic; }}

/* Marvis drill-down */
.marvis-symptoms {{ background: var(--neutral-50); border: 1px solid var(--neutral-200); border-radius: var(--r-md); padding: 10px 12px; display: grid; gap: 6px; }}
.marvis-symptom {{ display: grid; grid-template-columns: 130px 1fr 32px; align-items: center; gap: 10px; font-size: 12px; }}
.marvis-symptom-name {{ color: var(--neutral-700); font-weight: 500; text-transform: capitalize; font-feature-settings: 'tnum'; }}
.marvis-symptom-bar {{ height: 6px; background: var(--neutral-200); border-radius: 3px; overflow: hidden; }}
.marvis-symptom-bar > div {{ height: 100%; background: var(--neutral-700); border-radius: 3px; }}
.marvis-symptom-count {{ text-align: right; font-feature-settings: 'tnum'; color: var(--neutral-900); font-weight: 600; }}
.drift-name {{ font-weight: 600; font-size: 13px; color: #111827; display: flex; justify-content: space-between; align-items: center; }}
.drift-conf {{ font-size: 10px; padding: 1px 6px; border-radius: 8px; font-weight: 600; }}
.drift-conf-high {{ background: #fee2e2; color: #991b1b; }}
.drift-conf-low {{ background: #fef3c7; color: #92400e; }}
.drift-meta {{ font-size: 11px; color: #6b7280; margin-top: 2px; }}
.drift-meta code {{ background: #f3f4f6; padding: 1px 4px; border-radius: 3px; font-size: 10px; }}

.sb-table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
.sb-table th {{ text-align: left; padding: 6px 8px; background: #f9fafb; font-size: 10px; color: #6b7280; text-transform: uppercase; font-weight: 700; border-bottom: 1px solid #e5e7eb; }}
.sb-table th.num, .sb-table td.num {{ text-align: right; }}
.sb-table td {{ padding: 6px 8px; border-bottom: 1px solid #f3f4f6; }}
.sb-table code {{ background: #f3f4f6; padding: 1px 5px; border-radius: 3px; font-size: 11px; }}
/* Section-subtitle pattern — small text next to an h4 explaining context.
   Used by "Worst sites by critical events" to clarify what "critical" means. */
.sb-section-sub {{ font-size: 11px; font-weight: 400; color: var(--neutral-500); text-transform: none; letter-spacing: 0; margin-left: 8px; }}
/* Per-site worst-events table — top event chip + count badge */
.ws-top-event {{ font-size: 11px; color: var(--neutral-800); }}
.ws-top-event-n {{ display: inline-block; font-size: 10px; color: var(--neutral-500); font-feature-settings: 'tnum'; margin-left: 2px; }}

.recs {{ margin: 0; padding-left: 18px; }}
.recs li {{ font-size: 12px; line-height: 1.5; color: #374151; margin-bottom: 4px; }}

/* Silence signals block — sits at top of sidebar with engagement summary */
.silence-block {{ border-radius: 8px; padding: 12px 14px; margin-bottom: 16px; border-left: 4px solid #9ca3af; background: #f9fafb; }}
.silence-block.silence-silent  {{ border-left-color: #dc2626; background: #fef2f2; }}
.silence-block.silence-quiet   {{ border-left-color: #ca8a04; background: #fffbeb; }}
.silence-block.silence-vocal   {{ border-left-color: #16a34a; background: #f0fdf4; }}
.silence-block.silence-unknown {{ border-left-color: #9ca3af; background: #f9fafb; }}
.silence-header {{ display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }}
.silence-emoji {{ font-size: 18px; }}
.silence-tier-name {{ flex: 1; font-size: 13px; font-weight: 600; color: #111827; }}
.silence-score-val {{ font-size: 10px; color: #6b7280; font-variant-numeric: tabular-nums; }}
.silence-channels {{ margin: 0; padding-left: 0; list-style: none; }}
.silence-channels li {{ font-size: 11.5px; line-height: 1.6; color: #374151; padding: 2px 0; display: flex; align-items: baseline; gap: 6px; }}
.ch-status {{ display: inline-block; min-width: 50px; padding: 1px 6px; border-radius: 3px; font-size: 9px; font-weight: 700; text-transform: uppercase; text-align: center; letter-spacing: 0.04em; }}
.ticket-recent {{ color: var(--neutral-500); font-size: 11px; }}
.ch-silent  {{ background: #fee2e2; color: #991b1b; }}
.ch-partial {{ background: #fef3c7; color: #92400e; }}
.ch-engaged {{ background: #dcfce7; color: #166534; }}
.ch-unknown {{ background: #f3f4f6; color: #6b7280; }}

/* Inline silence emoji on org rows in the table */
.silence-row-mark {{ display: inline-block; margin-right: 4px; font-size: 11px; vertical-align: middle; }}
.silence-row-mark.tier-silent  {{ color: #dc2626; }}
.silence-row-mark.tier-quiet   {{ color: #ca8a04; }}
.silence-row-mark.tier-vocal   {{ color: #16a34a; }}
.drift-sle-row-mark {{ display: inline-block; margin-right: 4px; font-size: 11px; vertical-align: middle; color: var(--amber-600); }}

/* Engagement (silence) filter pills — same chassis as bucket-pill */
.silence-pill {{ padding: 6px 10px; border-radius: var(--r-md); font-size: 12px; font-weight: 500; cursor: pointer; user-select: none; border: 1px solid var(--neutral-200); background: var(--neutral-0); color: var(--neutral-700); transition: all 0.1s; text-align: left; display: flex; align-items: center; gap: 6px; }}
.silence-pill:hover {{ background: var(--neutral-50); }}
.silence-pill.active.sp-silent  {{ background: var(--neutral-900); color: var(--neutral-0); border-color: var(--neutral-900); }}
.silence-pill.active.sp-quiet   {{ background: var(--amber-50); color: var(--amber-700); border-color: var(--amber-100); }}
.silence-pill.active.sp-vocal   {{ background: var(--green-50); color: var(--green-700); border-color: var(--green-100); }}
.silence-pill.active.sp-unknown {{ background: var(--neutral-100); color: var(--neutral-600); border-color: var(--neutral-200); }}
.silence-pill.inactive {{ background: var(--neutral-0); color: var(--neutral-500); border-color: var(--neutral-200); }}
.silence-pill .bucket-check {{ display: inline-flex; width: 12px; align-items: center; justify-content: center; font-size: 10px; line-height: 1; }}
.silence-pill.inactive .bucket-check::before {{ content: ''; }}
.silence-pill.active .bucket-check::before {{ content: '✓'; }}

.muted-cell {{ color: var(--neutral-300); font-size: 11px; }}

/* Handoff package — collapsed-by-default panel under the score */
.handoff-block {{ margin-bottom: 16px; }}
.handoff-toggle {{ width: 100%; display: flex; align-items: center; gap: 8px; padding: 10px 12px; background: var(--neutral-900); color: var(--neutral-0); border: none; border-radius: var(--r-md); font-size: 13px; font-weight: 600; cursor: pointer; transition: background 0.1s; }}
.handoff-toggle:hover {{ background: var(--neutral-700); }}
.handoff-toggle.open {{ border-radius: var(--r-md) var(--r-md) 0 0; }}
.handoff-icon {{ font-size: 14px; }}
.handoff-label {{ flex: 1; text-align: left; }}
.handoff-chevron {{ font-size: 11px; transition: transform 0.15s; }}
.handoff-toggle.open .handoff-chevron {{ transform: rotate(180deg); }}
.handoff-panel {{ display: none; border: 1px solid #e5e7eb; border-top: none; border-radius: 0 0 8px 8px; background: #fafbfc; }}
.handoff-panel.open {{ display: block; }}
.handoff-actions {{ display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-bottom: 1px solid #e5e7eb; background: #fff; border-radius: 0 0 0 0; }}
.handoff-copy {{ padding: 4px 10px; background: #fff; border: 1px solid #d1d5db; border-radius: 5px; font-size: 11px; font-weight: 500; color: #374151; cursor: pointer; }}
.handoff-copy:hover {{ background: #f3f4f6; }}
.handoff-copied {{ font-size: 11px; color: #16a34a; font-weight: 600; }}

/* Rendered markdown */
.handoff-rendered {{ padding: 14px 16px 18px; font-size: 12.5px; line-height: 1.55; color: #1f2937; max-height: 600px; overflow-y: auto; }}

/* Tabs inside the handoff panel — separates the guided "Talking points" view
   (what to say to the customer) from the technical "Diagnostics" view (what
   we measured). Talking points is the default tab — Field opens the package
   and sees conversation prompts, not data dumps. */
.handoff-tabs {{ display: flex; gap: 4px; padding: 6px 10px 0; background: var(--neutral-50); border-top: 1px solid var(--neutral-100); }}
.handoff-tab {{ font: inherit; font-size: 12px; font-weight: 500; padding: 8px 14px; background: transparent; border: 1px solid transparent; border-bottom: 2px solid transparent; cursor: pointer; color: var(--neutral-500); transition: all 0.08s; border-top-left-radius: var(--r-md); border-top-right-radius: var(--r-md); }}
.handoff-tab:hover {{ color: var(--neutral-700); }}
.handoff-tab.active {{ color: var(--neutral-900); background: var(--neutral-0); border-color: var(--neutral-200); border-bottom-color: var(--neutral-0); position: relative; top: 1px; font-weight: 600; }}
.handoff-tab-panel {{ background: var(--neutral-0); }}

/* Talking-points cards — each finding gets a card with severity, why,
   talking points (the conversational prompts), and where (object + doc link).
   Severity is conveyed through a left border accent so the eye picks up
   priority without color-bombing the whole card. */
.tp-list-wrap {{ padding: 14px 14px 18px; max-height: 600px; overflow-y: auto; }}
.tp-empty {{ padding: 24px 16px; text-align: center; color: var(--neutral-600); font-size: 13px; line-height: 1.6; }}
.tp-empty-sub {{ color: var(--neutral-500); margin-top: 8px; font-size: 12px; }}
.tp-card {{ background: var(--neutral-0); border: 1px solid var(--neutral-200); border-left: 4px solid var(--neutral-300); border-radius: var(--r-md); padding: 12px 14px; margin-bottom: 10px; }}
.tp-card.tp-sev-critical {{ border-left-color: var(--red-600); }}
.tp-card.tp-sev-high {{ border-left-color: #ea580c; }}
.tp-card.tp-sev-medium {{ border-left-color: var(--amber-500); }}
.tp-card-header {{ display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }}
.tp-icon {{ font-size: 16px; }}
.tp-label {{ flex: 1; font-size: 13px; font-weight: 600; color: var(--neutral-900); line-height: 1.3; }}
.tp-sev-chip {{ font-size: 9px; font-weight: 700; padding: 2px 6px; border-radius: 3px; text-transform: uppercase; letter-spacing: 0.05em; }}
.tp-sev-critical-chip {{ background: var(--red-50); color: var(--red-700); }}
.tp-sev-high-chip {{ background: #fff7ed; color: #c2410c; }}
.tp-sev-medium-chip {{ background: var(--amber-50); color: var(--amber-700); }}
.tp-detail {{ font-size: 11px; color: var(--neutral-600); margin-bottom: 8px; font-family: 'JetBrains Mono', monospace; padding: 4px 8px; background: var(--neutral-50); border-radius: 4px; }}
.tp-section {{ margin-top: 10px; }}
.tp-section-label {{ font-size: 10px; font-weight: 600; color: var(--neutral-500); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 4px; }}
.tp-why {{ font-size: 12px; color: var(--neutral-700); line-height: 1.5; margin: 0; }}
.tp-list {{ margin: 0; padding-left: 20px; }}
.tp-list li {{ font-size: 12px; color: var(--neutral-700); line-height: 1.45; margin-bottom: 5px; }}
.tp-where {{ font-size: 11px; color: var(--neutral-600); line-height: 1.45; margin: 0; }}
.tp-where a {{ color: var(--hpe-green-700); text-decoration: none; border-bottom: 1px dotted var(--neutral-300); }}
.tp-where a:hover {{ border-bottom-color: var(--hpe-green); }}
.handoff-rendered h1 {{ font-size: 16px; font-weight: 700; color: #111827; margin: 0 0 10px 0; padding-bottom: 6px; border-bottom: 1px solid #e5e7eb; }}
.handoff-rendered h2 {{ font-size: 14px; font-weight: 700; color: #111827; margin: 16px 0 6px 0; }}
.handoff-rendered h3 {{ font-size: 13px; font-weight: 600; color: #374151; margin: 12px 0 4px 0; }}
.handoff-rendered h4 {{ font-size: 12px; font-weight: 600; color: #4b5563; text-transform: none; letter-spacing: normal; margin: 10px 0 4px 0; }}
.handoff-rendered p {{ margin: 0 0 8px 0; }}
.handoff-rendered ul, .handoff-rendered ol {{ margin: 4px 0 8px 0; padding-left: 22px; }}
.handoff-rendered li {{ margin-bottom: 3px; }}
.handoff-rendered code {{ font-family: ui-monospace, 'SF Mono', Consolas, monospace; font-size: 11px; background: #f3f4f6; padding: 1px 5px; border-radius: 3px; color: #be185d; }}
.handoff-rendered pre {{ background: #1f2937; color: #f3f4f6; padding: 10px 12px; border-radius: 6px; overflow-x: auto; margin: 6px 0 10px 0; }}
.handoff-rendered pre code {{ background: transparent; color: inherit; padding: 0; font-size: 11px; }}
.handoff-rendered strong {{ font-weight: 600; color: #111827; }}
.handoff-rendered em {{ color: #4b5563; }}
.handoff-table {{ width: 100%; border-collapse: collapse; font-size: 11px; margin: 6px 0 10px 0; }}
.handoff-table th {{ background: #f3f4f6; text-align: left; padding: 5px 8px; font-weight: 600; color: #374151; border-bottom: 1px solid #d1d5db; }}
.handoff-table td {{ padding: 5px 8px; border-bottom: 1px solid #f3f4f6; vertical-align: top; }}
</style>
</head>
<body>

<div class="topbar">
  <div class="brand">
    <img src="{HPE_LOGO_DATA_URI}" alt="HPE">
    <div class="brand-divider"></div>
    <h1>Customer Health Watchdog</h1>
  </div>
  <div class="stats">
    <span><strong id="stats-total">{n}</strong> orgs</span>
    <span><strong class="crit-num" id="stats-critical">{n_critical}</strong> critical</span>
    <span><strong class="watch-num" id="stats-watch">{n_watch}</strong> watch</span>
    <span><strong class="healthy-num" id="stats-healthy">{n_healthy}</strong> healthy</span>
  </div>
  <div class="annot-actions">
    <div class="export-dropdown">
      <button class="annot-btn export-toggle" id="export-toggle">↓ Export ▾</button>
      <div class="export-menu" id="export-menu">
        <button class="export-menu-item" data-action="export-html"
                title="Download this dashboard with your annotations embedded — share with teammates who can open it and see your notes immediately">
          HTML + notes
          <span class="export-menu-meta">Self-contained file with annotations</span>
        </button>
        <button class="export-menu-item" data-action="export-csv"
                title="Download org summary as CSV — respects active filters">
          CSV <span class="export-menu-count" id="export-csv-count"></span>
          <span class="export-menu-meta">Org summary, current filtered view</span>
        </button>
      </div>
    </div>
    <button class="annot-btn" id="annot-import-btn" title="Import annotations from a notes JSON file">↑ Import notes</button>
    <input type="file" id="annot-import-file" accept=".json,application/json" style="display:none">
    <span class="annot-count" id="annot-count" title="Annotations stored locally"></span>
  </div>
  <div class="ts">{ts}</div>
</div>

<div class="main" id="main">

  <!-- Left filter sidebar (collapsible, open by default) -->
  <aside class="filter-aside" id="filter-aside">
    <button class="fa-toggle" id="fa-toggle" title="Collapse filters">‹</button>
    <div class="fa-collapsed-label">FILTERS</div>
    <div class="fa-inner">
      <div class="fa-header">
        <h3 class="fa-title">Filters</h3>
        <span class="fa-active-count zero" id="fa-active-count">0</span>
      </div>

      <div class="match-count" id="match-count"></div>

      <div class="fa-section">
        <div class="fa-section-label">Search</div>
        <input type="search" class="search-box" id="search" placeholder="Org name…">
      </div>

      <div class="fa-section">
        <div class="fa-section-label">Buckets</div>
        <div class="bucket-toggles">
          <span class="bucket-pill active bp-c" data-bucket="Critical"><span class="bucket-check"></span>Critical</span>
          <span class="bucket-pill active bp-w" data-bucket="Watch"><span class="bucket-check"></span>Watch</span>
          <span class="bucket-pill active bp-h" data-bucket="Healthy"><span class="bucket-check"></span>Healthy</span>
        </div>
      </div>

      <div class="fa-section">
        <div class="fa-section-label">Engagement</div>
        <div class="bucket-toggles">
          <span class="silence-pill active sp-silent" data-silence="silent"><span class="bucket-check"></span>🔇 Silent</span>
          <span class="silence-pill active sp-quiet" data-silence="quiet"><span class="bucket-check"></span>Quiet</span>
          <span class="silence-pill active sp-vocal" data-silence="vocal"><span class="bucket-check"></span>Vocal</span>
          <span class="silence-pill active sp-unknown" data-silence="unknown"><span class="bucket-check"></span>Unknown</span>
        </div>
      </div>

      {cloud_filter_section}

      <div class="fa-section">
        <div class="fa-section-label">Annotation status</div>
        <div class="bucket-toggles">
          <span class="status-pill active sx-untriaged"   data-status="untriaged"><span class="bucket-check"></span>Untriaged</span>
          <span class="status-pill active sx-contacted"   data-status="contacted"><span class="bucket-check"></span>Contacted</span>
          <span class="status-pill active sx-in_progress" data-status="in_progress"><span class="bucket-check"></span>In progress</span>
          <span class="status-pill active sx-resolved"    data-status="resolved"><span class="bucket-check"></span>Resolved</span>
          <span class="status-pill active sx-ignore"      data-status="ignore"><span class="bucket-check"></span>Ignore</span>
        </div>
      </div>

      <div class="fa-section">
        <div class="fa-section-label">Thresholds</div>
        <div class="thresh-grid" id="thresh-grid">
          <!-- Populated by JS -->
        </div>
      </div>

      <div class="fa-footer">
        <button class="reset-btn" id="reset-btn">Reset all</button>
      </div>
    </div>
  </aside>

  <div class="content">

    <!-- View tab strip — switches main pane between Portfolio (default) and
         Portfolio Patterns. The two views share the same dashboard data but
         present different audiences: Portfolio is TAM/SE (per-customer
         outreach); Patterns is PM/Engineering (cross-customer signals). -->
    <div class="view-tabs">
      <button class="view-tab active" data-view="portfolio">Portfolio</button>
      <button class="view-tab" data-view="patterns">Portfolio patterns</button>
    </div>

    <!-- Portfolio view (default) — KPI tiles, insights, histogram, org table -->
    <div class="view-pane active" id="view-portfolio">

    <!-- KPI tile row — portfolio overview. Silently Suffering leads because
         it's the hackathon thesis: customers with problems but no engagement. -->
    <div class="kpi-grid">
      <div class="kpi-tile silent" data-preset="silently-suffering" role="button" tabindex="0" title="Filter: silent engagement + Critical bucket. Click again to clear.">
        <div class="kpi-label">Silently suffering</div>
        <div class="kpi-value" id="kpi-silently-suffering">{n_silently_suffering}</div>
        <div class="kpi-meta" id="kpi-silently-suffering-pct">{(100*n_silently_suffering/max(n,1)):.1f}% of portfolio</div>
      </div>
      <div class="kpi-tile alert" data-preset="critical" role="button" tabindex="0" title="Filter: Critical bucket only. Click again to clear.">
        <div class="kpi-label">Critical</div>
        <div class="kpi-value" id="kpi-critical">{n_critical}</div>
        <div class="kpi-meta" id="kpi-critical-pct">{(100*n_critical/max(n,1)):.1f}% of portfolio</div>
      </div>
      <div class="kpi-tile warn" data-preset="watch" role="button" tabindex="0" title="Filter: Watch bucket only. Click again to clear.">
        <div class="kpi-label">Watch</div>
        <div class="kpi-value" id="kpi-watch">{n_watch}</div>
        <div class="kpi-meta" id="kpi-watch-pct">{(100*n_watch/max(n,1)):.1f}% of portfolio</div>
      </div>
      <div class="kpi-tile good" data-preset="healthy" role="button" tabindex="0" title="Filter: Healthy bucket only. Click again to clear.">
        <div class="kpi-label">Healthy</div>
        <div class="kpi-value" id="kpi-healthy">{n_healthy}</div>
        <div class="kpi-meta" id="kpi-healthy-pct">{(100*n_healthy/max(n,1)):.1f}% of portfolio</div>
      </div>
    </div>

    {insights_html}

    <!-- Histogram -->
    <div class="hist">
      <div class="hist-title">Composite score distribution</div>
      <svg class="hist-svg" id="hist-svg" viewBox="0 0 1000 90" preserveAspectRatio="none"></svg>
    </div>

    <!-- Org table -->
    <div class="orgs">
      <div class="orgs-scroll" id="orgs-scroll">
        <table>
          <thead>
            <tr>
              <th data-sort="rank" class="num">#</th>
              <th data-sort="org_name" style="min-width:340px">Org <span class="arrow"></span></th>
              <th data-sort="composite" class="num">Composite <span class="arrow"></span></th>
              <th data-sort="trend" class="num">Trend</th>
              <th data-sort="worst">Worst signal <span class="arrow"></span></th>
              <th data-sort="num_switches" class="num">Switches <span class="arrow"></span></th>
              {cloud_header_html}
              <th data-sort="tickets_30d" class="num">Tickets (30d) <span class="arrow"></span></th>
            </tr>
          </thead>
          <tbody id="org-rows"></tbody>
        </table>
      </div>
      <div class="empty" id="empty-state" style="display:none">No orgs match the current filters.</div>
    </div>

    </div><!-- /view-portfolio -->

    <!-- Portfolio Patterns view — PM/Engineering audience. Always reflects
         the full portfolio (does not respect main-view filters); the purpose
         is cross-portfolio pattern detection, which is meaningless on a
         filtered subset. -->
    <div class="view-pane" id="view-patterns">
      {patterns_html}
    </div>

  </div>
</div>

<!-- Sidebar -->
<div class="sidebar" id="sidebar">
  <button class="sb-close" id="sb-close" title="Close (Esc)">×</button>
  <div id="sb-body"></div>
</div>

<script>
const ORGS = {rows_json};
const SIDEBAR = {sidebar_json};
const HANDOFF = {handoff_json};
// Composite-score signal weights (mirrored from WEIGHTS dict in Python).
// Used by the SLE-exclusion logic to recompute composite + bucket when
// the user excludes sites. Keys match the keys in each org's `scores`
// object: sle / events / marvis / best_practice / drift.
const WEIGHTS = {weights_json};

// ── Filter state ─────────────────────────────────────────────────────
const state = {{
  search: '',
  buckets: new Set(['Critical', 'Watch', 'Healthy']),  // Default: show all
  silenceTiers: new Set(['silent', 'quiet', 'vocal', 'unknown']),  // All on by default
  // Annotation status — all 5 active by default so nothing's hidden
  // until the user deliberately filters.
  statuses: new Set(['untriaged', 'contacted', 'in_progress', 'resolved', 'ignore']),
  // Cloud filter — populated from CLOUDS const at load time. All clouds on
  // by default. Only meaningful in multi-cloud runs (single-cloud runs hide
  // the pill section entirely).
  clouds: new Set({clouds_json}),
  thresholds: {{}},  // {{key: {{op: '>=' | '<=', val: number}}}}
  sortKey: 'composite',
  sortDir: 'asc',
  selected: null,   // org_id of selected row (for sidebar)
}};
const CLOUDS = {clouds_json};
const SHOW_CLOUD_COL = {show_cloud_col};

// ── Annotations ──────────────────────────────────────────────────────
// Annotations live in localStorage so they survive across re-renders
// (each weekly run produces a new HTML but the same org_ids — annotations
// stay attached). Per-org dict shape:
//   {{ status, assignee, note, updated_at, updated_by }}
// Status is one of: untriaged (default), contacted, in_progress, resolved, ignore.
// Annotations for orgs NOT in the current run are preserved in storage —
// they may reappear in a future run.
const ANNOT_STORAGE_KEY = 'watchdog_annotations_v1';
const ANNOT_USER_KEY = 'watchdog_annot_user_v1';

function loadAnnotations() {{
  try {{
    const raw = localStorage.getItem(ANNOT_STORAGE_KEY);
    return raw ? JSON.parse(raw) : {{}};
  }} catch (e) {{
    console.warn('Could not load annotations:', e);
    return {{}};
  }}
}}

function saveAnnotations(annots) {{
  try {{
    localStorage.setItem(ANNOT_STORAGE_KEY, JSON.stringify(annots));
    return true;
  }} catch (e) {{
    // QuotaExceededError if user wrote 5MB+ of notes — rare but handled.
    alert('Could not save annotation: ' + e.message + '. You may have hit the browser storage limit.');
    return false;
  }}
}}

function getAnnotation(orgId) {{
  const all = loadAnnotations();
  return all[orgId] || {{ status: 'untriaged', assignee: '', note: '', updated_at: null, updated_by: '', excludedSites: [] }};
}}

function setAnnotation(orgId, updates) {{
  const all = loadAnnotations();
  const cur = all[orgId] || {{ status: 'untriaged', assignee: '', note: '', updated_at: null, updated_by: '', excludedSites: [] }};
  const merged = Object.assign({{}}, cur, updates, {{
    updated_at: new Date().toISOString(),
    updated_by: (localStorage.getItem(ANNOT_USER_KEY) || '').trim() || cur.updated_by || '',
  }});
  // Auto-prune fully-empty annotations so import/export stays clean.
  // excludedSites count too: an org with ONLY excluded sites is still a real
  // annotation that should persist.
  const hasExcludes = Array.isArray(merged.excludedSites) && merged.excludedSites.length > 0;
  if (merged.status === 'untriaged' && !merged.assignee && !merged.note && !hasExcludes) {{
    delete all[orgId];
  }} else {{
    all[orgId] = merged;
  }}
  saveAnnotations(all);
  updateAnnotCount();
  return merged;
}}

function updateAnnotCount() {{
  const all = loadAnnotations();
  const n = Object.keys(all).length;
  const el = document.getElementById('annot-count');
  if (el) {{
    el.textContent = n > 0 ? `(${{n}} stored)` : '';
  }}
}}

// Threshold filter definitions (label, key, op, default, min, max, step)
const THRESHOLDS = [
  {{ label: 'Composite',   key: 'composite',     op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'SLE',         key: 's_sle',         op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'Events',      key: 's_events',      op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'Marvis',      key: 's_marvis',      op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'Best Pract.', key: 's_bp',          op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'Drift',       key: 's_drift',       op: '<=', def: 100, min: 0, max: 100, step: 1 }},
  {{ label: 'Marvis ct',   key: 'marvis_count',  op: '>=', def: 0,   min: 0, max: 200, step: 1 }},
  // Switches threshold has a non-zero default (20) so the dashboard opens
  // with small/test orgs hidden by default. Drag the slider to 0 to see
  // every org. The KPI tiles and other counts reflect the filtered set,
  // so opening with this default means the headline numbers describe the
  // "meaningful orgs" view, not the raw portfolio including test installs.
  {{ label: 'Switches',    key: 'num_switches',  op: '>=', def: 20,  min: 0, max: 5000, step: 10 }},
  {{ label: 'Sites',       key: 'num_sites',     op: '>=', def: 0,   min: 0, max: 500,  step: 1 }},
  {{ label: 'Tickets',     key: 'tickets_30d',   op: '<=', def: 50,  min: 0, max: 50,   step: 1 }},
];

// Initialize threshold state with defaults (which mean "no constraint")
THRESHOLDS.forEach(t => {{
  state.thresholds[t.key] = {{ op: t.op, val: t.def, def: t.def }};
}});

// Composite threshold stays at 100 (def) — show all orgs by default.
// Operator can drag the slider to focus on the bottom-N if desired.

// ── Threshold UI builder ─────────────────────────────────────────────
function buildThresholds() {{
  const grid = document.getElementById('thresh-grid');
  grid.innerHTML = THRESHOLDS.map(t => {{
    const cur = state.thresholds[t.key];
    return `
      <div class="thresh" data-key="${{t.key}}">
        <span class="thresh-label">${{t.label}}</span>
        <span class="thresh-op">${{t.op}}</span>
        <input type="number" class="thresh-input" data-key="${{t.key}}"
               value="${{cur.val}}" min="${{t.min}}" max="${{t.max}}" step="${{t.step}}">
        <input type="range" class="thresh-slider" data-key="${{t.key}}"
               value="${{cur.val}}" min="${{t.min}}" max="${{t.max}}" step="${{t.step}}">
      </div>`;
  }}).join('');
  grid.querySelectorAll('.thresh-input, .thresh-slider').forEach(el => {{
    el.addEventListener('input', e => {{
      const key = e.target.dataset.key;
      const v = Number(e.target.value);
      state.thresholds[key].val = v;
      // sync paired control
      grid.querySelectorAll(`[data-key="${{key}}"]`).forEach(p => {{
        if (p !== e.target) p.value = v;
      }});
      render();
    }});
  }});
}}

// ── Filter logic ─────────────────────────────────────────────────────
function getOrgValue(o, key) {{
  switch (key) {{
    case 's_sle':    return (o.scores && o.scores.sle) || 0;
    case 's_events': return (o.scores && o.scores.events) || 0;
    case 's_marvis': return (o.scores && o.scores.marvis) || 0;
    case 's_bp':     return (o.scores && o.scores.best_practice) || 0;
    case 's_drift':  return (o.scores && o.scores.drift) || 0;
    case 'tickets_30d': return (o.tickets_30d === null || o.tickets_30d === undefined) ? 0 : o.tickets_30d;
    default:         return o[key] !== undefined ? o[key] : 0;
  }}
}}

// Apply SLE per-site exclusions to an org. Returns either the original
// org (if no exclusions) or a shallow copy with composite + bucket +
// scores.sle adjusted. Also sets sle_excluded_count for UI affordances.
//
// Math:
//   sites_with_data' = sites_with_data - excluded_with_data
//   total_cells'     = sites_with_data' * 4
//   degraded_pairs'  = pairs where site_id NOT in excluded
//   sle_score'       = (total' - degraded') / total' * 100
//   composite'       = weighted blend with the same weights as Python
//
// `excluded_with_data` is the count of excluded site_ids that appear in
// degraded_site_ids — those are the sites we can prove had data. Sites
// excluded that don't appear in pairs would either have been clean
// (excluded from the score wouldn't change anything) or weren't in the
// SLE response at all (no impact). Counting them as "had data" gives
// the user's assertion priority: they said exclude, we exclude.
function getAdjustedOrg(o) {{
  const annot = getAnnotation(o.org_id);
  const excluded = Array.isArray(annot.excludedSites) ? annot.excludedSites : [];
  if (excluded.length === 0 || !o.sle_recompute) return o;
  const r = o.sle_recompute;
  // Total cells in the original SLE score (sum of reported metric-cells
  // across sites — already excludes missing-metric cells).
  const origTotalCells = r.total_cells || 0;
  // How many cells each site contributed. Missing entries mean that site
  // had zero reporting metrics in the included set (treat as 0).
  const perSiteCells = r.per_site_cells || {{}};
  const pairs = Array.isArray(r.degraded_pairs) ? r.degraded_pairs : [];
  const excludedSet = new Set(excluded);
  // The set of excluded sites that we have evidence for — either they
  // contributed cells (in per_site_cells) or they have degraded pairs.
  // Sites the user excludes but that we never saw don't affect the math.
  const excludedWithData = new Set();
  for (const sid of Object.keys(perSiteCells)) {{
    if (excludedSet.has(sid) && perSiteCells[sid] > 0) excludedWithData.add(sid);
  }}
  // Fallback: degraded_pairs is authoritative evidence of data presence
  // even if per_site_cells is missing (older saved JSON without the
  // per_site_cells field).
  for (const p of pairs) {{
    if (p.site_id && excludedSet.has(p.site_id)) excludedWithData.add(p.site_id);
  }}
  if (excludedWithData.size === 0) return o;
  // Subtract the excluded sites' cell contributions from both numerator
  // and denominator. For sites we have per_site_cells for, use the exact
  // count; for sites we only know about from degraded_pairs (old data),
  // assume 4 cells (the pre-fix denominator assumption).
  let cellsToRemove = 0;
  for (const sid of excludedWithData) {{
    cellsToRemove += (perSiteCells[sid] != null) ? perSiteCells[sid] : 4;
  }}
  const adjTotal = Math.max(0, origTotalCells - cellsToRemove);
  // Degraded pairs whose site_id NOT excluded
  let adjDegraded = 0;
  for (const p of pairs) {{
    if (p.site_id && !excludedSet.has(p.site_id)) adjDegraded++;
  }}
  // If excluding everything zeros out the denominator, fall back to 75
  // (neutral) — matches Python's score_sle behavior.
  const newSleScore = adjTotal > 0
    ? Math.round(((adjTotal - adjDegraded) / adjTotal) * 100 * 10) / 10
    : 75;
  // Recompute composite using the canonical weights
  const oldScores = o.scores || {{}};
  const newScores = Object.assign({{}}, oldScores, {{ sle: newSleScore }});
  let newComposite = 0;
  for (const key of Object.keys(WEIGHTS)) {{
    newComposite += (newScores[key] || 0) * WEIGHTS[key];
  }}
  newComposite = Math.round(newComposite * 10) / 10;
  const newBucket = newComposite >= 70 ? 'Healthy' : (newComposite >= 40 ? 'Watch' : 'Critical');
  // Shallow copy with adjusted fields. Recompute worst signal too —
  // after SLE jumps, a different signal may become the worst.
  let newWorstKey = null;
  let newWorstVal = 100;
  for (const k of Object.keys(newScores)) {{
    if (newScores[k] < newWorstVal) {{ newWorstVal = newScores[k]; newWorstKey = k; }}
  }}
  const newWorstLabel = newWorstKey
    ? newWorstKey.replace(/_/g, ' ').replace(/\\b\\w/g, c => c.toUpperCase())
    : '—';
  return Object.assign({{}}, o, {{
    composite: newComposite,
    bucket: newBucket,
    scores: newScores,
    worst: newWorstLabel,
    worst_val: newWorstVal,
    sle_adjusted: true,
    sle_original_composite: o.composite,
    sle_original_score: oldScores.sle,
    sle_excluded_count: excludedWithData.size,
    sle_adjusted_total_cells: adjTotal,
    sle_adjusted_degraded: adjDegraded,
  }});
}}

function passesFilters(o) {{
  // Search
  if (state.search && !o.org_name.toLowerCase().includes(state.search.toLowerCase())) return false;
  // Bucket — defensive: only filter out orgs whose bucket the UI actually
  // knows about. If a future Python version emits a 4th bucket the JS
  // doesn't have pills for, those orgs still show up (rather than being
  // silently filtered out, which is what bit us before).
  const KNOWN_BUCKETS = new Set(['Critical', 'Watch', 'Healthy']);
  if (KNOWN_BUCKETS.has(o.bucket) && !state.buckets.has(o.bucket)) return false;
  // Silence tier
  if (!state.silenceTiers.has(o.silence_tier || 'unknown')) return false;
  // Annotation status — pulled fresh from localStorage on every filter pass
  // so changes from the sidebar take effect without page reload.
  const annot = getAnnotation(o.org_id);
  if (!state.statuses.has(annot.status || 'untriaged')) return false;
  // Cloud filter — only consulted when there's more than one cloud in the
  // run. Single-cloud runs leave state.clouds containing the only value, so
  // this always passes.
  if (state.clouds.size > 0 && !state.clouds.has(o.cloud || 'unknown')) return false;
  // Thresholds. Skip filtering only when the current value is a TRUE no-op
  // (>= 0 or <= max), not just "equal to default." The default may itself
  // be a meaningful constraint (e.g., Switches >= 20 is the new default
  // and IS a real filter; we should still apply it).
  for (const t of THRESHOLDS) {{
    const cur = state.thresholds[t.key];
    const isNoop = (cur.op === '>=' && cur.val <= 0)
                || (cur.op === '<=' && cur.val >= t.max);
    if (isNoop) continue;
    const v = getOrgValue(o, t.key);
    if (cur.op === '<=' && v > cur.val) return false;
    if (cur.op === '>=' && v < cur.val) return false;
  }}
  return true;
}}

// ── Sort ─────────────────────────────────────────────────────────────
function sortRows(rows) {{
  const k = state.sortKey;
  const dir = state.sortDir === 'asc' ? 1 : -1;
  return rows.slice().sort((a, b) => {{
    let av, bv;
    if (k === 'rank') {{ av = a.composite; bv = b.composite; }}
    else if (k === 'trend') {{ av = a.trend === null ? -999 : a.trend; bv = b.trend === null ? -999 : b.trend; }}
    else {{ av = a[k]; bv = b[k]; }}
    if (typeof av === 'string') {{
      return av.localeCompare(bv) * dir;
    }}
    return ((av || 0) - (bv || 0)) * dir;
  }});
}}

// ── Render ───────────────────────────────────────────────────────────
function scoreColor(v) {{
  if (v >= 80) return '#16a34a';
  if (v >= 60) return '#ca8a04';
  if (v >= 40) return '#ea580c';
  return '#dc2626';
}}

function trendCell(t) {{
  if (t === null || t === undefined) return '<span class="trend-new">new</span>';
  if (t > 2)  return `<span class="trend-up">↑ ${{t > 0 ? '+' : ''}}${{Math.round(t)}}</span>`;
  if (t < -2) return `<span class="trend-down">↓ ${{Math.round(t)}}</span>`;
  return '<span class="trend-flat">— stable</span>';
}}

// ── Virtualized row rendering ───────────────────────────────────────
// At 250 orgs the dashboard already feels sluggish on filter change;
// at 2500+ it's unusable without virtualization. The strategy:
//
//   1. Keep ALL filtered rows as a JS array (cheap — just object refs)
//   2. Render only the rows visible in the scroll viewport (+ small buffer)
//   3. Use top/bottom <tr> spacers with fixed heights to preserve the
//      scrollbar position math (scroll y → visible row range)
//   4. On scroll, recalculate visible range, re-render only those rows
//
// We pin row height at ROW_H px so visible-range math is closed-form.
// CSS sets height: 49px on .orgs td and `table-layout: fixed` so rows
// don't drift; if a future row needs more height (e.g. multi-line org
// names) we'll need to switch to dynamic-height virtualization.
const ROW_H = 49;
const OVERSCAN = 6;  // rows above/below the viewport, smooths fast scrolling
let _filteredCache = [];  // last filter+sort result, used by scroll handler

function buildRowHtml(o, rank) {{
  const sel = state.selected === o.org_id ? 'selected' : '';
  const composite = Math.round(o.composite);
  // Show silent icon ONLY for "silently suffering" orgs: silent + Critical
  // bucket (composite < 40). Tighter than the bucket-below-Healthy
  // threshold because we want this icon to mark the sharpest worst-of-
  // worst silent orgs, not every silent org with imperfect scores.
  const isSilentlySuffering = o.silence_tier === 'silent' && composite < 40;
  const tierEmoji = isSilentlySuffering ? '🔇' : '';
  const tierTitle = isSilentlySuffering ? 'Silently suffering — has problems but no support engagement' : '';
  const silenceMark = tierEmoji
    ? `<span class="silence-row-mark tier-silent" title="${{tierTitle}}">${{tierEmoji}}</span>`
    : '';
  // Drift icon: this org has at least one switch with CLI commits this
  // week. Surfaces the "operator is making manual config changes" signal.
  const driftSleMark = o.has_drift
    ? `<span class="drift-sle-row-mark" title="Config drift detected — switches with CLI commits in last 7 days">⚡</span>`
    : '';
  const tkText = (o.tickets_30d === null || o.tickets_30d === undefined)
    ? '<span class="muted-cell">—</span>' : o.tickets_30d;
  // Annotation status chip — reads localStorage on every render.
  // Cheap (already-warm cache) and ensures changes from the sidebar
  // are reflected immediately in the row.
  const annot = getAnnotation(o.org_id);
  const status = annot.status || 'untriaged';
  const statusLabels = {{
    untriaged: '', contacted: 'Contacted',
    in_progress: 'In Progress', resolved: 'Resolved', ignore: 'Ignore'
  }};
  const statusChip = status !== 'untriaged'
    ? `<span class="row-status-chip rs-${{status}}">${{statusLabels[status]}}</span>`
    : '';
  const rowExtraCls = status === 'ignore' ? ' row-ignore' : '';
  return `
    <tr class="${{sel}}${{rowExtraCls}}" data-id="${{o.org_id}}">
      <td class="num rank-cell">${{rank}}</td>
      <td class="org-cell">
        ${{silenceMark}}${{driftSleMark}}${{statusChip}}${{escapeHtml(o.org_name)}}
      </td>
      <td class="num">
        <span class="score-pill" style="background:${{scoreColor(composite)}}20;color:${{scoreColor(composite)}}">${{composite}}</span>
      </td>
      <td class="num">${{trendCell(o.trend)}}</td>
      <td><span class="worst-chip" style="background:${{scoreColor(o.worst_val)}}15;color:${{scoreColor(o.worst_val)}};border:1px solid ${{scoreColor(o.worst_val)}}30">${{escapeHtml(o.worst)}} <span class="worst-chip-val">${{Math.round(o.worst_val)}}</span></span></td>
      <td class="num">${{o.num_switches}}</td>
      ${{SHOW_CLOUD_COL ? `<td><span class="row-cloud-chip">${{escapeHtml(o.cloud || 'unknown')}}</span></td>` : ''}}
      <td class="num">${{tkText}}</td>
    </tr>`;
}}

function renderVisibleRows() {{
  const scroll = document.getElementById('orgs-scroll');
  const tbody = document.getElementById('org-rows');
  const total = _filteredCache.length;
  if (total === 0) {{
    tbody.innerHTML = '';
    return;
  }}
  const scrollTop = scroll.scrollTop;
  const viewportH = scroll.clientHeight;
  // Closed-form visible range from scroll position. Subtract overscan to
  // pre-render rows just above the visible area so quick scroll-up doesn't
  // flash blank tiles. Clamp to [0, total-1].
  const firstVisible = Math.max(0, Math.floor(scrollTop / ROW_H) - OVERSCAN);
  const lastVisible  = Math.min(total - 1,
    Math.ceil((scrollTop + viewportH) / ROW_H) + OVERSCAN);

  const topSpacerH = firstVisible * ROW_H;
  const botSpacerH = Math.max(0, (total - 1 - lastVisible) * ROW_H);

  // Build only the visible slice. Rank is the global filtered-list index
  // (1-based) so users see "1, 2, 3..." continuous even across virtualization.
  const parts = [];
  // Top spacer: a tr whose height absorbs all skipped rows above the viewport.
  // colspan=99 keeps it from breaking column alignment (no header has 99 cols).
  parts.push(`<tr class="orgs-spacer-top" aria-hidden="true"><td colspan="99" style="padding:0;border:0;height:${{topSpacerH}}px"></td></tr>`);
  for (let i = firstVisible; i <= lastVisible; i++) {{
    parts.push(buildRowHtml(_filteredCache[i], i + 1));
  }}
  parts.push(`<tr class="orgs-spacer-bot" aria-hidden="true"><td colspan="99" style="padding:0;border:0;height:${{botSpacerH}}px"></td></tr>`);
  tbody.innerHTML = parts.join('');
}}

let _scrollRafPending = false;
function onOrgsScroll() {{
  // Throttle scroll handler with requestAnimationFrame — keeps things at 60fps
  // even on aggressive scrolling. Without this, fast wheel scrolls would
  // trigger one renderVisibleRows() per scroll event (hundreds per second).
  if (_scrollRafPending) return;
  _scrollRafPending = true;
  requestAnimationFrame(() => {{
    _scrollRafPending = false;
    renderVisibleRows();
  }});
}}

function render() {{
  // Apply SLE per-site exclusions: orgs with excluded sites get their
  // SLE signal score, composite, and bucket recomputed here. Everything
  // downstream (filters, KPI tile counts, histogram, table rendering)
  // operates on the adjusted view.
  //
  // We rebuild ADJUSTED_ORGS on every render call because the user may
  // have toggled exclusions since last render. The original ORGS array
  // stays intact — adjustments are applied in shallow copies.
  const ADJUSTED_ORGS = ORGS.map(getAdjustedOrg);
  const filtered = ADJUSTED_ORGS.filter(passesFilters);
  const sorted = sortRows(filtered);

  // Active filter count (everything off-default, including search and bucket changes)
  let activeCount = 0;
  if (state.search) activeCount++;
  if (state.buckets.size < 3) activeCount++;
  if (state.silenceTiers.size < 4) activeCount++;
  if (state.statuses.size < 5) activeCount++;
  if (CLOUDS.length > 1 && state.clouds.size < CLOUDS.length) activeCount++;
  THRESHOLDS.forEach(t => {{
    const cur = state.thresholds[t.key];
    if (cur.val !== cur.def) activeCount++;
  }});
  const ac = document.getElementById('fa-active-count');
  ac.textContent = activeCount;
  ac.classList.toggle('zero', activeCount === 0);

  // Modified marker on threshold rows
  document.querySelectorAll('.thresh').forEach(row => {{
    const key = row.dataset.key;
    const cur = state.thresholds[key];
    if (cur && cur.val !== cur.def) row.classList.add('modified');
    else row.classList.remove('modified');
  }});

  // KPI tile + topbar count recompute. Numbers reflect the FILTERED set,
  // not the full portfolio. Click a tile to filter to its preset; tiles
  // then show "X of Y in this filter" implicitly via the "Showing X of Y"
  // line below the tiles. Tile click toggles filter so clicking again
  // restores the unfiltered view.
  //
  // Silently-suffering definition matches Python: silent AND composite < 40.
  // If the Python threshold ever changes, update both sides together.
  let f_critical = 0, f_watch = 0, f_healthy = 0, f_silently_suffering = 0;
  for (const o of filtered) {{
    const c = o.composite;
    if (c < 40)        f_critical++;
    else if (c < 70)   f_watch++;
    else               f_healthy++;
    if (o.silence_tier === 'silent' && c < 40) f_silently_suffering++;
  }}
  const fLen = filtered.length;
  const pct = (v) => fLen > 0 ? (100 * v / fLen).toFixed(1) : '0.0';
  // Tiles
  document.getElementById('kpi-silently-suffering').textContent = f_silently_suffering;
  document.getElementById('kpi-silently-suffering-pct').textContent = pct(f_silently_suffering) + '% of portfolio';
  document.getElementById('kpi-critical').textContent = f_critical;
  document.getElementById('kpi-critical-pct').textContent = pct(f_critical) + '% of portfolio';
  document.getElementById('kpi-watch').textContent = f_watch;
  document.getElementById('kpi-watch-pct').textContent = pct(f_watch) + '% of portfolio';
  document.getElementById('kpi-healthy').textContent = f_healthy;
  document.getElementById('kpi-healthy-pct').textContent = pct(f_healthy) + '% of portfolio';
  // Topbar chips
  const stTotal = document.getElementById('stats-total');
  if (stTotal) stTotal.textContent = fLen;
  const stC = document.getElementById('stats-critical');
  if (stC) stC.textContent = f_critical;
  const stW = document.getElementById('stats-watch');
  if (stW) stW.textContent = f_watch;
  const stH = document.getElementById('stats-healthy');
  if (stH) stH.textContent = f_healthy;

  // Match count
  const mc = document.getElementById('match-count');
  if (filtered.length === ORGS.length) {{
    mc.innerHTML = `Showing all <strong>${{filtered.length}}</strong> orgs`;
  }} else {{
    mc.innerHTML = `Showing <strong>${{filtered.length}}</strong> of <span class="muted">${{ORGS.length}}</span> orgs`;
  }}

  // Histogram (always over filtered set)
  renderHistogram(filtered);

  // Table — virtualized. Set the cache, scroll to top on filter changes,
  // then render the now-visible slice.
  const tbody = document.getElementById('org-rows');
  const empty = document.getElementById('empty-state');
  _filteredCache = sorted;
  if (sorted.length === 0) {{
    tbody.innerHTML = '';
    empty.style.display = '';
  }} else {{
    empty.style.display = 'none';
    // Don't auto-reset scroll position on every render — that would jerk
    // the user away from where they were when they click a sort header.
    // Only the scroll handler calls renderVisibleRows() on scroll events.
    renderVisibleRows();
  }}

  // Update sort arrows
  document.querySelectorAll('th[data-sort]').forEach(th => {{
    const arrow = th.querySelector('.arrow');
    if (!arrow) return;
    arrow.textContent = th.dataset.sort === state.sortKey
      ? (state.sortDir === 'asc' ? '↑' : '↓')
      : '';
  }});

  // Sync the KPI tile active-state highlight to match current filter state.
  updateKpiTilePresets();
}}

function escapeHtml(s) {{
  if (s === null || s === undefined) return '';
  return String(s).replace(/[&<>"']/g, c => ({{
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }})[c]);
}}

// ── Histogram ────────────────────────────────────────────────────────
function renderHistogram(rows) {{
  const svg = document.getElementById('hist-svg');
  const W = 1000, H = 90;
  // 10 bins of 10 score points each
  const bins = new Array(10).fill(0);
  rows.forEach(r => {{
    const idx = Math.min(9, Math.max(0, Math.floor(r.composite / 10)));
    bins[idx]++;
  }});
  const maxCount = Math.max(1, ...bins);
  const barW = W / 10 - 4;
  // Per-bin color: red (0-40 critical), orange (40-60), amber (60-70 watch), green (70-100 healthy)
  const colors = ['#dc2626','#dc2626','#dc2626','#dc2626','#ea580c','#ea580c','#ca8a04','#ca8a04','#16a34a','#16a34a'];
  let svgHtml = '';
  for (let i = 0; i < 10; i++) {{
    const x = i * (W / 10) + 2;
    const h = bins[i] === 0 ? 0 : Math.max(2, (bins[i] / maxCount) * 60);
    const y = 70 - h;
    const lo = i * 10;
    const hi = (i + 1) * 10;
    svgHtml += `<rect class="hist-bar" data-lo="${{lo}}" data-hi="${{hi}}"
                x="${{x}}" y="${{y}}" width="${{barW}}" height="${{h}}"
                fill="${{colors[i]}}" rx="2">
                <title>${{lo}}–${{hi}}: ${{bins[i]}} org${{bins[i]===1?'':'s'}}</title></rect>`;
    if (bins[i] > 0) {{
      svgHtml += `<text class="hist-count" x="${{x + barW/2}}" y="${{y - 3}}">${{bins[i]}}</text>`;
    }}
    svgHtml += `<text class="hist-label" x="${{x + barW/2}}" y="84">${{lo}}-${{hi}}</text>`;
  }}
  svg.innerHTML = svgHtml;
  // Click bar → set composite range filter
  svg.querySelectorAll('.hist-bar').forEach(bar => {{
    bar.addEventListener('click', e => {{
      const lo = Number(bar.dataset.lo);
      const hi = Number(bar.dataset.hi);
      // Set composite ≤ hi (we only have one comparator per threshold)
      state.thresholds.composite.val = hi;
      // sync UI
      document.querySelectorAll('[data-key="composite"]').forEach(el => el.value = hi);
      render();
    }});
  }});
}}

// ── Sidebar ──────────────────────────────────────────────────────────
function openSidebar(orgId) {{
  state.selected = orgId;
  document.getElementById('sb-body').innerHTML = SIDEBAR[orgId] || '';
  document.getElementById('sidebar').classList.add('open');
  document.getElementById('main').classList.add('sb-open');
  // Update row highlight without full re-render (preserves scroll position)
  document.querySelectorAll('#org-rows tr').forEach(tr => {{
    tr.classList.toggle('selected', tr.dataset.id === orgId);
  }});
  // Annotation editor lives inside the handoff package (only present for
  // Critical / Watch orgs — composite < HANDOFF_SCORE_THRESHOLD). Healthy
  // orgs don't get a handoff and thus can't be annotated from here. This
  // matches the workflow story: notes are for orgs that need action.
  const mount = document.querySelector(`.annot-mount[data-org-id="${{orgId}}"]`);
  if (mount) {{
    mount.innerHTML = buildAnnotationEditor(orgId);
    wireAnnotationEditor(orgId);
  }}
  wireHandoff(orgId);
  // SLE per-site exclusions — apply persisted exclusions to the rendered
  // drill-down + wire click handlers on Exclude buttons.
  wireSleExclusions(orgId);
}}

// ── SLE per-site exclusions ──────────────────────────────────────────
// User can mark individual sites as "excluded from SLE score" — for
// known maintenance windows, decommissioned sites, or otherwise
// uncountable situations. Persisted as part of the org's annotation.
// The score is recomputed in-place from the data island the server
// embeds in the SLE section.
function wireSleExclusions(orgId) {{
  const block = document.querySelector(`.sle-block[data-org-id="${{orgId}}"]`);
  if (!block) return;  // Org has no SLE section (e.g., Healthy, no data)
  // Read the structured data from the block's data-sle-data attribute.
  // Using a data attribute rather than a script tag because the whole
  // sidebar HTML lives inside a JSON string in another script tag —
  // a nested closing-script substring would break everything.
  const rawData = block.dataset.sleData;
  if (!rawData) return;
  let sleData;
  try {{
    sleData = JSON.parse(rawData);
  }} catch (e) {{
    console.warn('Could not parse SLE data:', e);
    return;
  }}
  // Apply current exclusion state to the rendered rows
  applySleExclusionState(orgId, block, sleData);
  // Wire click handlers on every Exclude button in this block
  block.querySelectorAll('.sle-exclude-btn').forEach(btn => {{
    btn.addEventListener('click', () => {{
      const siteId = btn.dataset.siteId;
      if (!siteId) return;
      toggleSleExclusion(orgId, siteId);
      applySleExclusionState(orgId, block, sleData);
    }});
  }});
}}

function toggleSleExclusion(orgId, siteId) {{
  const a = getAnnotation(orgId);
  const cur = new Set(Array.isArray(a.excludedSites) ? a.excludedSites : []);
  if (cur.has(siteId)) {{
    cur.delete(siteId);
  }} else {{
    cur.add(siteId);
  }}
  setAnnotation(orgId, {{ excludedSites: Array.from(cur) }});
  // Trigger full re-render: the org's composite + bucket may have shifted,
  // which affects table sort order, KPI tile counts, histogram bars, the
  // "showing X of Y" line, and the row's bucket pill. render() is cheap
  // (operates on the in-memory ORGS array, no network).
  render();
}}

function applySleExclusionState(orgId, block, sleData) {{
  // Find the org and compute the adjusted view from the canonical helper.
  // This guarantees the sidebar shows the same numbers as the org table /
  // KPI tiles / histogram (which all use getAdjustedOrg).
  const orig = ORGS.find(o => o.org_id === orgId);
  if (!orig) return;
  const adj = getAdjustedOrg(orig);
  const isAdjusted = !!adj.sle_adjusted;

  const a = getAnnotation(orgId);
  const excluded = new Set(Array.isArray(a.excludedSites) ? a.excludedSites : []);

  // Toggle row styling + button text on degraded-pair rows
  block.querySelectorAll('.sle-finding').forEach(row => {{
    const sid = row.dataset.siteId;
    const isExcluded = sid && excluded.has(sid);
    row.classList.toggle('sle-excluded', isExcluded);
    const btn = row.querySelector('.sle-exclude-btn');
    if (btn) btn.textContent = isExcluded ? 'Excluded ✕' : 'Exclude';
  }});

  // Update the SLE block header — show "(adjusted: X/Y · Z%, vs ...% raw)"
  const adjSpan = block.querySelector('.sle-score-adjustment');
  const noteSpan = block.querySelector('.sle-exclusion-note');
  if (!isAdjusted) {{
    if (adjSpan) adjSpan.style.display = 'none';
    if (noteSpan) noteSpan.style.display = 'none';
  }} else {{
    if (adjSpan) {{
      const origTotal = (orig.sle_recompute && orig.sle_recompute.total_cells) || 0;
      const origDegraded = (orig.sle_recompute && Array.isArray(orig.sle_recompute.degraded_pairs))
        ? orig.sle_recompute.degraded_pairs.length : 0;
      const origScore = origTotal > 0
        ? Math.round((origTotal - origDegraded) / origTotal * 100)
        : 0;
      const adjTotal = adj.sle_adjusted_total_cells || 0;
      const adjDeg = adj.sle_adjusted_degraded || 0;
      const adjScore = adjTotal > 0 ? Math.round((adjTotal - adjDeg) / adjTotal * 100) : 0;
      adjSpan.textContent = ` (adjusted: ${{adjDeg}}/${{adjTotal}} · ${{adjScore}}%, vs ${{origScore}}% raw)`;
      adjSpan.style.display = '';
    }}
    if (noteSpan) {{
      const n = adj.sle_excluded_count || 0;
      noteSpan.textContent = ` · ${{n}} site${{n === 1 ? '' : 's'}} excluded by user`;
      noteSpan.style.display = '';
    }}
  }}

  // Update the sidebar score header to match the adjusted composite +
  // bucket. The original values stay accessible via data-orig-* attrs so
  // we can switch back when exclusions are cleared.
  const sbScore = document.querySelector(`.sb-score[data-org-id="${{orgId}}"]`);
  if (sbScore) {{
    const scoreNum = sbScore.querySelector('.sb-score-num');
    const bucketEl = sbScore.querySelector('.sb-bucket');
    const noteEl = sbScore.querySelector('.sb-score-adjusted-note');
    if (isAdjusted) {{
      // Show adjusted composite + bucket; previous values noted underneath
      const newScore = Math.round(adj.composite);
      if (scoreNum) {{
        scoreNum.textContent = newScore;
        scoreNum.style.color = scoreColor(newScore);
      }}
      if (bucketEl) {{
        const newBucketClass = adj.bucket === 'Healthy' ? 'h'
          : adj.bucket === 'Watch' ? 'w'
          : 'c';
        bucketEl.textContent = adj.bucket;
        bucketEl.className = `sb-bucket sb-bucket-${{newBucketClass}}`;
      }}
      if (noteEl) {{
        const origScore = bucketEl ? bucketEl.dataset.origBucket : '';
        const origNum = scoreNum ? scoreNum.dataset.origScore : '';
        noteEl.textContent = `Adjusted from ${{origNum}} (${{origScore}}) · ${{adj.sle_excluded_count}} site${{adj.sle_excluded_count === 1 ? '' : 's'}} excluded`;
        noteEl.style.display = '';
      }}
    }} else {{
      // Restore original values from data-orig-* attrs
      if (scoreNum) {{
        const origScore = scoreNum.dataset.origScore || '';
        scoreNum.textContent = origScore;
        scoreNum.style.color = scoreColor(Number(origScore));
      }}
      if (bucketEl) {{
        const origBucket = bucketEl.dataset.origBucket || '';
        const origBucketClass = origBucket === 'Healthy' ? 'h'
          : origBucket === 'Watch' ? 'w'
          : 'c';
        bucketEl.textContent = origBucket;
        bucketEl.className = `sb-bucket sb-bucket-${{origBucketClass}}`;
      }}
      if (noteEl) {{
        noteEl.textContent = '';
        noteEl.style.display = 'none';
      }}
    }}
  }}
}}

function buildAnnotationEditor(orgId) {{
  const a = getAnnotation(orgId);
  const STATUS_OPTS = [
    ['untriaged',   'Untriaged'],
    ['contacted',   'Contacted'],
    ['in_progress', 'In Progress'],
    ['resolved',    'Resolved'],
    ['ignore',      'Ignore'],
  ];
  const statusOptionsHtml = STATUS_OPTS.map(([v, l]) =>
    `<option value="${{v}}"${{a.status === v ? ' selected' : ''}}>${{l}}</option>`
  ).join('');
  const updatedMeta = a.updated_at
    ? `Last edited ${{formatRelative(a.updated_at)}}${{a.updated_by ? ' by ' + escapeHtml(a.updated_by) : ''}}`
    : 'No notes yet';
  return `
    <div class="annot-section" data-org-id="${{orgId}}">
      <div class="annot-row">
        <label class="annot-label" for="annot-status-${{orgId}}">Status</label>
        <select class="annot-select" id="annot-status-${{orgId}}" data-field="status">
          ${{statusOptionsHtml}}
        </select>
        <button class="annot-clear" data-action="clear">Clear</button>
      </div>
      <div class="annot-row">
        <label class="annot-label" for="annot-assignee-${{orgId}}">Assigned to</label>
        <input class="annot-input" id="annot-assignee-${{orgId}}" data-field="assignee"
               type="text" placeholder="e.g. John Doe" value="${{escapeHtml(a.assignee || '')}}">
      </div>
      <div>
        <textarea class="annot-textarea" id="annot-note-${{orgId}}" data-field="note"
                  placeholder="Notes — e.g. called customer 2026-05-08, working on storm-control rollout..."
                  maxlength="2000">${{escapeHtml(a.note || '')}}</textarea>
        <div class="annot-meta">${{updatedMeta}}</div>
      </div>
    </div>`;
}}

function wireAnnotationEditor(orgId) {{
  const section = document.querySelector(`.annot-section[data-org-id="${{orgId}}"]`);
  if (!section) return;
  // Auto-save on blur (text inputs/textarea) and on change (select).
  // Avoiding per-keystroke save to prevent localStorage churn.
  section.querySelectorAll('[data-field]').forEach(el => {{
    const field = el.dataset.field;
    const evt = el.tagName === 'SELECT' ? 'change' : 'blur';
    el.addEventListener(evt, () => {{
      // If user typed in 'updated_by' nowhere — prompt once per session
      // before saving the first annotation, so we can label edits.
      ensureUserIdentified();
      setAnnotation(orgId, {{ [field]: el.value }});
      // Re-render rows so the row chip + ignore-styling update immediately.
      render();
      // Re-display this org's editor to refresh the "last edited" meta line.
      const sb = document.getElementById('sb-body');
      if (sb && state.selected === orgId) {{
        // Refresh only the meta line, not the whole section — avoids
        // losing input focus mid-typing.
        const meta = section.querySelector('.annot-meta');
        const a = getAnnotation(orgId);
        if (meta && a.updated_at) {{
          meta.textContent = `Last edited ${{formatRelative(a.updated_at)}}` +
                              (a.updated_by ? ' by ' + a.updated_by : '');
        }}
      }}
    }});
  }});
  // Clear button
  const clearBtn = section.querySelector('[data-action="clear"]');
  if (clearBtn) {{
    clearBtn.addEventListener('click', () => {{
      if (!confirm('Clear all annotations for this org?')) return;
      const all = loadAnnotations();
      delete all[orgId];
      saveAnnotations(all);
      updateAnnotCount();
      // Re-open the sidebar to pick up cleared state.
      openSidebar(orgId);
      render();
    }});
  }}
}}

function ensureUserIdentified() {{
  if (localStorage.getItem(ANNOT_USER_KEY)) return;
  const who = prompt('Your name or email (will appear on your annotations):', '');
  if (who && who.trim()) {{
    localStorage.setItem(ANNOT_USER_KEY, who.trim());
  }} else {{
    // Tag as "anonymous" so they're not re-prompted every save
    localStorage.setItem(ANNOT_USER_KEY, 'anonymous');
  }}
}}

function formatRelative(iso) {{
  try {{
    const t = new Date(iso).getTime();
    const dt = (Date.now() - t) / 1000;
    if (dt < 60) return 'just now';
    if (dt < 3600) return Math.floor(dt / 60) + 'm ago';
    if (dt < 86400) return Math.floor(dt / 3600) + 'h ago';
    if (dt < 604800) return Math.floor(dt / 86400) + 'd ago';
    return new Date(iso).toLocaleDateString();
  }} catch (e) {{
    return iso;
  }}
}}
function wireHandoff(orgId) {{
  const toggle = document.querySelector('.handoff-toggle');
  if (!toggle) return;  // Healthy org — no handoff section
  const panel  = document.querySelector('.handoff-panel');
  // If this org has any annotation content, auto-expand the handoff so the
  // user sees their notes immediately on open. Also reflect that in the
  // button label so the indicator is visible even when collapsed.
  const annot = getAnnotation(orgId);
  const hasAnnot = annot.status !== 'untriaged' || annot.assignee || annot.note;
  if (hasAnnot) {{
    panel.classList.add('open');
    toggle.classList.add('open');
    toggle.querySelector('.handoff-label').textContent = 'Hide handoff package (has notes)';
  }}
  toggle.addEventListener('click', () => {{
    const isOpen = panel.classList.toggle('open');
    toggle.classList.toggle('open', isOpen);
    const a = getAnnotation(orgId);
    const hasA = a.status !== 'untriaged' || a.assignee || a.note;
    toggle.querySelector('.handoff-label').textContent =
      isOpen
        ? (hasA ? 'Hide handoff package (has notes)' : 'Hide handoff package')
        : (hasA ? 'Open handoff package (has notes)' : 'Open handoff package');
  }});
  // If annotations exist but the panel was closed initially, still surface
  // the indicator in the closed-state label too.
  if (hasAnnot && !panel.classList.contains('open')) {{
    toggle.querySelector('.handoff-label').textContent = 'Open handoff package (has notes)';
  }}
  // Tab switching — talking points vs diagnostics. Talking points is the
  // default tab (server-rendered active class), but we wire click handlers
  // here so the user can flip to raw diagnostics when they want the data.
  panel.querySelectorAll('.handoff-tab').forEach(tab => {{
    tab.addEventListener('click', () => {{
      const target = tab.dataset.tab;
      panel.querySelectorAll('.handoff-tab').forEach(t => {{
        t.classList.toggle('active', t.dataset.tab === target);
      }});
      panel.querySelectorAll('.handoff-tab-panel').forEach(p => {{
        p.style.display = (p.dataset.tab === target) ? '' : 'none';
      }});
    }});
  }});
  const copyBtn  = document.querySelector('.handoff-copy');
  const copiedSp = document.querySelector('.handoff-copied');
  if (copyBtn) {{
    copyBtn.addEventListener('click', async () => {{
      // Prepend annotation context to the copied markdown so anyone
      // reading the handoff package sees the TAM's notes / status first.
      const a = getAnnotation(orgId);
      let annotPrefix = '';
      if (a.status !== 'untriaged' || a.assignee || a.note) {{
        const statusLabels = {{
          contacted: 'Contacted', in_progress: 'In Progress',
          resolved: 'Resolved', ignore: 'Ignore'
        }};
        annotPrefix = '## TAM annotation\\n\\n';
        if (a.status && a.status !== 'untriaged') {{
          annotPrefix += `- Status: **${{statusLabels[a.status] || a.status}}**\\n`;
        }}
        if (a.assignee) annotPrefix += `- Assigned to: ${{a.assignee}}\\n`;
        if (a.updated_at) {{
          annotPrefix += `- Last edited: ${{formatRelative(a.updated_at)}}`;
          if (a.updated_by) annotPrefix += ` by ${{a.updated_by}}`;
          annotPrefix += '\\n';
        }}
        if (a.note) annotPrefix += `\\n${{a.note}}\\n`;
        annotPrefix += '\\n---\\n\\n';
      }}
      const md = annotPrefix + (HANDOFF[orgId] || '');
      try {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          await navigator.clipboard.writeText(md);
        }} else {{
          // Fallback for older browsers / non-secure context
          const ta = document.createElement('textarea');
          ta.value = md;
          ta.style.position = 'fixed';
          ta.style.left = '-9999px';
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          document.body.removeChild(ta);
        }}
        copiedSp.style.display = '';
        setTimeout(() => {{ copiedSp.style.display = 'none'; }}, 1500);
      }} catch (e) {{
        copiedSp.textContent = 'Copy failed';
        copiedSp.style.color = '#dc2626';
        copiedSp.style.display = '';
        setTimeout(() => {{
          copiedSp.style.display = 'none';
          copiedSp.textContent = 'Copied!';
          copiedSp.style.color = '';
        }}, 2000);
      }}
    }});
  }}
}}
function closeSidebar() {{
  state.selected = null;
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('main').classList.remove('sb-open');
  document.querySelectorAll('#org-rows tr.selected').forEach(tr => tr.classList.remove('selected'));
}}

// KPI tile click handlers — each tile is a filter preset shortcut.
// Clicking a tile REPLACES the filter state with the tile's preset.
// Clicking the SAME tile again (when already active) CLEARS filters back
// to "show everything." This makes tiles feel like one-click pivots into
// a specific portfolio view, not additive toggles like the pills below.
//
// The presets:
//   silently-suffering: silence={{silent}} AND buckets={{Critical}}
//   critical:           buckets={{Critical}}, silence={{all}}
//   watch:              buckets={{Watch}}, silence={{all}}
//   healthy:            buckets={{Healthy}}, silence={{all}}
//
// Why "Healthy" excludes silent: a healthy org that's also silent isn't
// a problem worth surfacing. The Silently Suffering tile catches the
// problem state (Critical AND silent); Healthy is for the affirmative-good
// view, which means all silence tiers regardless of engagement level.
//
// Declared BEFORE the initial `render()` call below because render() now
// calls updateKpiTilePresets() to refresh active-state highlighting on
// every re-render. Having the const declarations after the first call
// would hit the Temporal Dead Zone and throw.
const KPI_PRESETS = {{
  'silently-suffering': {{
    buckets: new Set(['Critical']),
    silenceTiers: new Set(['silent']),
  }},
  'critical': {{
    buckets: new Set(['Critical']),
    silenceTiers: new Set(['silent', 'quiet', 'vocal', 'unknown']),
  }},
  'watch': {{
    buckets: new Set(['Watch']),
    silenceTiers: new Set(['silent', 'quiet', 'vocal', 'unknown']),
  }},
  'healthy': {{
    buckets: new Set(['Healthy']),
    silenceTiers: new Set(['silent', 'quiet', 'vocal', 'unknown']),
  }},
}};

// Check whether current state matches a preset exactly. Used both to
// detect "click on already-active tile = clear filters" behavior and to
// sync the .active-preset visual class with what's currently filtered
// (so manually setting pills to match a preset highlights the matching
// tile, and vice versa).
function stateMatchesPreset(preset) {{
  if (state.buckets.size !== preset.buckets.size) return false;
  for (const b of preset.buckets) if (!state.buckets.has(b)) return false;
  if (state.silenceTiers.size !== preset.silenceTiers.size) return false;
  for (const t of preset.silenceTiers) if (!state.silenceTiers.has(t)) return false;
  return true;
}}

// Sync the visual state of bucket and silence pills to match state.*.
// Called after a tile click since tile clicks bypass the per-pill handlers.
function syncBucketAndSilencePillVisuals() {{
  document.querySelectorAll('.bucket-pill').forEach(p => {{
    const active = state.buckets.has(p.dataset.bucket);
    p.classList.toggle('active', active);
    p.classList.toggle('inactive', !active);
  }});
  document.querySelectorAll('.silence-pill').forEach(p => {{
    const active = state.silenceTiers.has(p.dataset.silence);
    p.classList.toggle('active', active);
    p.classList.toggle('inactive', !active);
  }});
}}

// Update the .active-preset highlight on KPI tiles. Called from render()
// so the visual reflects current state whether it was reached via a tile
// click OR by manually setting pills to a preset-matching combination.
function updateKpiTilePresets() {{
  document.querySelectorAll('.kpi-tile').forEach(tile => {{
    const presetKey = tile.dataset.preset;
    if (!presetKey || !KPI_PRESETS[presetKey]) return;
    const matches = stateMatchesPreset(KPI_PRESETS[presetKey]);
    tile.classList.toggle('active-preset', matches);
  }});
}}

// Default filter state used to "clear" filters when an active tile is
// re-clicked. Mirrors what state.buckets and state.silenceTiers were
// initialized to at the top of this script. Defined here so both initial
// state and "clear" use the same source.
const DEFAULT_BUCKETS = new Set(['Critical', 'Watch', 'Healthy']);
const DEFAULT_SILENCE = new Set(['silent', 'quiet', 'vocal', 'unknown']);

function applyKpiTilePreset(presetKey) {{
  const preset = KPI_PRESETS[presetKey];
  if (!preset) return;
  // Toggle behavior: if state already matches this preset, clear filters.
  // Otherwise replace state with this preset's filters.
  if (stateMatchesPreset(preset)) {{
    state.buckets = new Set(DEFAULT_BUCKETS);
    state.silenceTiers = new Set(DEFAULT_SILENCE);
  }} else {{
    state.buckets = new Set(preset.buckets);
    state.silenceTiers = new Set(preset.silenceTiers);
  }}
  syncBucketAndSilencePillVisuals();
  render();  // render() calls updateKpiTilePresets() to refresh active highlight
}}

document.querySelectorAll('.kpi-tile').forEach(tile => {{
  tile.addEventListener('click', () => applyKpiTilePreset(tile.dataset.preset));
  // Keyboard support: Enter / Space activate (matches role="button").
  tile.addEventListener('keydown', (e) => {{
    if (e.key === 'Enter' || e.key === ' ') {{
      e.preventDefault();
      applyKpiTilePreset(tile.dataset.preset);
    }}
  }});
}});

// View tab switching — Portfolio vs Patterns. The patterns view is a fixed
// portfolio-wide aggregation (it does NOT respect main-view filters); the
// rationale is that cross-portfolio pattern detection is meaningless on a
// filtered subset. The button click only toggles which pane is visible.
document.querySelectorAll('.view-tab').forEach(tab => {{
  tab.addEventListener('click', () => {{
    const target = tab.dataset.view;
    document.querySelectorAll('.view-tab').forEach(t => {{
      t.classList.toggle('active', t === tab);
    }});
    document.querySelectorAll('.view-pane').forEach(p => {{
      p.classList.toggle('active', p.id === `view-${{target}}`);
    }});
  }});
}});

// ── Wire up ──────────────────────────────────────────────────────────
buildThresholds();
render();

// Virtualized scroll handler — see renderVisibleRows for the math.
document.getElementById('orgs-scroll').addEventListener('scroll', onOrgsScroll, {{ passive: true }});

// Debounce search input — fires render() 150ms after the user stops
// typing. Without this, every keystroke would re-filter + re-render
// the whole table (acceptable at 250 orgs, painful at 2500). The 150ms
// delay is short enough that interactive search still feels live.
let _searchDebounce = null;
document.getElementById('search').addEventListener('input', e => {{
  state.search = e.target.value;
  if (_searchDebounce) clearTimeout(_searchDebounce);
  _searchDebounce = setTimeout(() => {{
    _searchDebounce = null;
    render();
  }}, 150);
}});

document.querySelectorAll('.bucket-pill').forEach(p => {{
  p.addEventListener('click', () => {{
    const b = p.dataset.bucket;
    if (state.buckets.has(b)) {{
      state.buckets.delete(b);
      p.classList.remove('active');
      p.classList.add('inactive');
    }} else {{
      state.buckets.add(b);
      p.classList.add('active');
      p.classList.remove('inactive');
    }}
    render();
  }});
}});
// All bucket pills start active (Critical, Watch, Healthy) — show full portfolio.

// Silence-tier pills — same chassis as bucket-pill
document.querySelectorAll('.silence-pill').forEach(p => {{
  p.addEventListener('click', () => {{
    const t = p.dataset.silence;
    if (state.silenceTiers.has(t)) {{
      state.silenceTiers.delete(t);
      p.classList.remove('active');
      p.classList.add('inactive');
    }} else {{
      state.silenceTiers.add(t);
      p.classList.add('active');
      p.classList.remove('inactive');
    }}
    render();
  }});
}});

// Annotation status filter pills — same chassis as silence pills.
document.querySelectorAll('.status-pill').forEach(p => {{
  p.addEventListener('click', () => {{
    const t = p.dataset.status;
    if (state.statuses.has(t)) {{
      state.statuses.delete(t);
      p.classList.remove('active');
      p.classList.add('inactive');
    }} else {{
      state.statuses.add(t);
      p.classList.add('active');
      p.classList.remove('inactive');
    }}
    render();
  }});
}});

// Cloud filter pills — only present in multi-cloud runs. Same chassis.
document.querySelectorAll('.cloud-pill').forEach(p => {{
  p.addEventListener('click', () => {{
    const c = p.dataset.cloud;
    if (state.clouds.has(c)) {{
      state.clouds.delete(c);
      p.classList.remove('active');
      p.classList.add('inactive');
    }} else {{
      state.clouds.add(c);
      p.classList.add('active');
      p.classList.remove('inactive');
    }}
    render();
  }});
}});

// HTML+notes export — bundles current dashboard HTML with annotations
// embedded as a <script> tag. Receiver opens the file, their browser
// runs the seed step on page load, annotations show up immediately.
//
// Why fetch our own URL? document.documentElement.outerHTML doesn't include
// the doctype, scripts that have already executed are serialized in their
// modified DOM state, and form inputs reflect current values. Fetching the
// original source is cleaner — preserves what users would have received on
// download anyway.
async function exportHtmlWithNotes() {{
  const all = loadAnnotations();
  let htmlSource;
  try {{
    const resp = await fetch(window.location.href);
    htmlSource = await resp.text();
  }} catch (e) {{
    // file:// URLs can't always be fetched on all browsers; fall back to
    // serializing the current DOM. Not perfect but viable.
    htmlSource = '<!DOCTYPE html>\\n' + document.documentElement.outerHTML;
  }}
  // Strip any previously-embedded preseed block so re-exports don't stack.
  htmlSource = htmlSource.replace(
    /<script id="watchdog-preseed-annotations"[\\s\\S]*?<\\/script>/g, ''
  );
  // Inject preseed block right before </body>. JSON-stringified once for
  // the script content; we want the JSON itself to be the value, not a
  // double-encoded string.
  const preseedScript = `<script id="watchdog-preseed-annotations" type="application/json">${{
    JSON.stringify({{
      schema: 'watchdog_annotations_v1',
      exported_at: new Date().toISOString(),
      exported_by: localStorage.getItem(ANNOT_USER_KEY) || '',
      annotations: all,
    }})
  }}</`+`script>`;
  const injected = htmlSource.replace(
    /<\\/body>/i,
    preseedScript + '\\n</body>'
  );
  const blob = new Blob([injected], {{ type: 'text/html' }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  const d = new Date().toISOString().slice(0, 10);
  a.download = `watchdog_dashboard_${{d}}.html`;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}}

// ── CSV export ──────────────────────────────────────────────────────
// Org-summary CSV, respects active filters. One row per visible org.
// Columns chosen to match what's useful in a spreadsheet: identifiers,
// composite + 5 signal scores, inventory counts, engagement signal,
// tickets, drift flag, and annotation fields (joined from localStorage).
//
// CSV escaping: RFC-4180 — wrap fields containing comma/quote/newline in
// double quotes; escape inner double quotes by doubling them.
function csvEscape(v) {{
  if (v === null || v === undefined) return '';
  const s = String(v);
  if (s.includes(',') || s.includes('"') || s.includes('\\n') || s.includes('\\r')) {{
    return '"' + s.replace(/"/g, '""') + '"';
  }}
  return s;
}}

function buildOrgSummaryCsv(filteredOrgs) {{
  const cols = [
    ['org_id', 'Org ID'],
    ['org_name', 'Org Name'],
    ['composite', 'Composite'],
    ['bucket', 'Bucket'],
    ['trend', 'Trend'],
    ['s_sle', 'SLE'],
    ['s_events', 'Events'],
    ['s_marvis', 'Marvis'],
    ['s_bp', 'Best Practice'],
    ['s_drift', 'Drift'],
    ['num_switches', 'Switches'],
    // APs column removed — num_aps from /orgs/stats was unreliable
    // (returned 0 for orgs with claimed APs in some token-scope scenarios).
    // Switches are the unit of measure for wired-assurance scoring.
    ['num_sites', 'Sites'],
    ['silence_tier', 'Engagement'],
    ['tickets_30d', 'Tickets (30d)'],
    ['marvis_count', 'Marvis Actions'],
    ['has_drift', 'Has Drift'],
    // Annotation fields — pulled fresh from localStorage per org.
    ['annot_status', 'Status'],
    ['annot_assignee', 'Assigned To'],
    ['annot_note', 'Notes'],
    ['annot_updated_at', 'Notes Updated'],
    ['annot_updated_by', 'Notes Updated By'],
  ];
  const header = cols.map(c => csvEscape(c[1])).join(',');
  const lines = [header];
  for (const o of filteredOrgs) {{
    const annot = getAnnotation(o.org_id);
    const row = cols.map(([key]) => {{
      switch (key) {{
        case 'annot_status':       return csvEscape(annot.status || 'untriaged');
        case 'annot_assignee':     return csvEscape(annot.assignee || '');
        case 'annot_note':         return csvEscape(annot.note || '');
        case 'annot_updated_at':   return csvEscape(annot.updated_at || '');
        case 'annot_updated_by':   return csvEscape(annot.updated_by || '');
        case 'has_drift':          return o.has_drift ? 'true' : 'false';
        case 'trend':              return o.trend === null || o.trend === undefined ? '' : o.trend;
        // Signal scores live under o.scores — share the same getter the
        // filter pipeline uses so behavior stays consistent.
        case 's_sle': case 's_events': case 's_marvis':
        case 's_bp':  case 's_drift':
          return csvEscape(getOrgValue(o, key));
        default:                   return csvEscape(o[key]);
      }}
    }}).join(',');
    lines.push(row);
  }}
  // BOM prefix so Excel opens UTF-8 correctly (otherwise non-ASCII names
  // like "Acme Café" turn into "Acme CafÃ©" in Excel on Windows).
  return '\\uFEFF' + lines.join('\\r\\n') + '\\r\\n';
}}

function exportCsv() {{
  // Apply SLE exclusions before filtering — exported scores match what's
  // shown on screen, not the original (pre-exclusion) values.
  const filtered = ORGS.map(getAdjustedOrg).filter(passesFilters);
  const csv = buildOrgSummaryCsv(filtered);
  const blob = new Blob([csv], {{ type: 'text/csv;charset=utf-8' }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  const d = new Date().toISOString().slice(0, 10);
  // Filename reflects the subset so it's obvious from disk view whether
  // the export was filtered. "X-of-Y" pattern matches what we show in
  // the dropdown menu.
  a.download = (filtered.length === ORGS.length)
    ? `watchdog_export_${{d}}_${{ORGS.length}}-orgs.csv`
    : `watchdog_export_${{d}}_${{filtered.length}}-of-${{ORGS.length}}-orgs.csv`;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}}

// ── Export dropdown wiring ───────────────────────────────────────────
function updateExportCsvCount() {{
  // Match what exportCsv() does — apply exclusions before filtering.
  const filtered = ORGS.map(getAdjustedOrg).filter(passesFilters);
  const el = document.getElementById('export-csv-count');
  if (!el) return;
  el.textContent = (filtered.length === ORGS.length)
    ? `(all ${{ORGS.length}})`
    : `(${{filtered.length}} of ${{ORGS.length}})`;
}}

document.getElementById('export-toggle').addEventListener('click', (e) => {{
  e.stopPropagation();
  const menu = document.getElementById('export-menu');
  const toggle = document.getElementById('export-toggle');
  const isOpen = menu.classList.toggle('open');
  toggle.classList.toggle('open', isOpen);
  if (isOpen) updateExportCsvCount();
}});

// Close menu on outside click
document.addEventListener('click', (e) => {{
  const menu = document.getElementById('export-menu');
  const toggle = document.getElementById('export-toggle');
  if (!menu.contains(e.target) && e.target !== toggle) {{
    menu.classList.remove('open');
    toggle.classList.remove('open');
  }}
}});

// Menu items
document.querySelectorAll('.export-menu-item').forEach(item => {{
  item.addEventListener('click', () => {{
    const action = item.dataset.action;
    if (action === 'export-html') exportHtmlWithNotes();
    else if (action === 'export-csv') exportCsv();
    // Close menu after action
    document.getElementById('export-menu').classList.remove('open');
    document.getElementById('export-toggle').classList.remove('open');
  }});
}});

// Preseed loader — runs on every page load. Reads the embedded preseed
// block (if present) and merges into localStorage. Silent for no-conflict
// case; prompts on real conflicts.
function loadPreseededAnnotations() {{
  const el = document.getElementById('watchdog-preseed-annotations');
  if (!el) return;
  let preseed;
  try {{
    preseed = JSON.parse(el.textContent);
  }} catch (e) {{
    console.warn('Could not parse preseed annotations:', e);
    return;
  }}
  if (!preseed || preseed.schema !== 'watchdog_annotations_v1' ||
      typeof preseed.annotations !== 'object') {{
    return;
  }}
  // Idempotency: if we already loaded this exact preseed (same export
  // timestamp), skip. Prevents re-prompting on every reload.
  const lastSeenKey = 'watchdog_preseed_last_seen';
  const seenAt = localStorage.getItem(lastSeenKey);
  if (seenAt === preseed.exported_at) return;

  const local = loadAnnotations();
  const incoming = preseed.annotations;
  // Categorize each incoming org_id into: new (no local), agree (same
  // updated_at), conflict (local has newer or different updated_at).
  const conflicts = [];
  const merges = [];
  for (const orgId of Object.keys(incoming)) {{
    const remote = incoming[orgId];
    const localA = local[orgId];
    if (!localA) {{
      merges.push([orgId, remote]);
      continue;
    }}
    // Skip identical entries (same updated_at) — no merge needed.
    if (localA.updated_at === remote.updated_at) continue;
    conflicts.push([orgId, remote, localA]);
  }}

  if (conflicts.length === 0) {{
    // No-conflict case — silent merge.
    for (const [orgId, remote] of merges) local[orgId] = remote;
    saveAnnotations(local);
    localStorage.setItem(lastSeenKey, preseed.exported_at);
    updateAnnotCount();
    if (merges.length > 0) {{
      console.log(`Imported ${{merges.length}} preseeded annotation(s) from ${{preseed.exported_by || 'export'}}.`);
    }}
    return;
  }}

  // Conflict case — prompt user. Three buttons via a custom modal would
  // be nicer but a simple confirm/cancel keeps the implementation small.
  const conflictSummary =
    `This dashboard came with ${{conflicts.length}} annotation conflict(s) ` +
    `from ${{preseed.exported_by || 'a teammate'}}.\\n\\n` +
    `OK to merge with last-write-wins (newer wins per org)?\\n` +
    `Cancel to keep your own annotations and discard the imported ones.`;
  const wantMerge = confirm(conflictSummary);
  if (wantMerge) {{
    // Merge: for each conflict, keep newer; also bring in all the
    // no-conflict additions.
    for (const [orgId, remote] of merges) local[orgId] = remote;
    for (const [orgId, remote, localA] of conflicts) {{
      const lT = Date.parse(localA.updated_at || 0) || 0;
      const rT = Date.parse(remote.updated_at || 0) || 0;
      if (rT > lT) local[orgId] = remote;
    }}
    saveAnnotations(local);
    updateAnnotCount();
  }}
  // Record we've seen this preseed regardless of decision so we don't
  // keep prompting on every reload.
  localStorage.setItem(lastSeenKey, preseed.exported_at);
  render();
}}
loadPreseededAnnotations();

// Annotation import — reads a JSON file, merges into localStorage with
// per-field last-write-wins conflict resolution.
document.getElementById('annot-import-btn').addEventListener('click', () => {{
  document.getElementById('annot-import-file').click();
}});

document.getElementById('annot-import-file').addEventListener('change', (e) => {{
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (ev) => {{
    let imported;
    try {{
      imported = JSON.parse(ev.target.result);
    }} catch (err) {{
      alert('Could not parse JSON: ' + err.message);
      return;
    }}
    if (!imported || imported.schema !== 'watchdog_annotations_v1' ||
        typeof imported.annotations !== 'object') {{
      alert('File does not look like a watchdog annotations export. Expected schema "watchdog_annotations_v1".');
      return;
    }}
    const incoming = imported.annotations;
    const local = loadAnnotations();
    let added = 0, updated = 0, skipped = 0;
    for (const orgId of Object.keys(incoming)) {{
      const remote = incoming[orgId];
      const localA = local[orgId];
      if (!localA) {{
        local[orgId] = remote;
        added++;
        continue;
      }}
      // Per-field last-write-wins resolution. The annotation as a whole
      // doesn't have one timestamp — each field can have been edited
      // independently. We compare the whole-record updated_at since we
      // don't track per-field timestamps. Simpler and good enough.
      const localT = Date.parse(localA.updated_at || 0) || 0;
      const remoteT = Date.parse(remote.updated_at || 0) || 0;
      if (remoteT > localT) {{
        local[orgId] = remote;
        updated++;
      }} else {{
        skipped++;
      }}
    }}
    saveAnnotations(local);
    updateAnnotCount();
    render();
    alert(`Import complete:\n  Added: ${{added}}\n  Updated: ${{updated}}\n  Skipped (older): ${{skipped}}`);
    // Reset the file input so importing the same file again works.
    e.target.value = '';
  }};
  reader.readAsText(file);
}});

// Initialize annotation count badge on page load.
updateAnnotCount();

document.getElementById('reset-btn').addEventListener('click', () => {{
  state.search = '';
  document.getElementById('search').value = '';
  state.buckets = new Set(['Critical', 'Watch', 'Healthy']);
  document.querySelectorAll('.bucket-pill').forEach(p => {{
    p.classList.add('active'); p.classList.remove('inactive');
  }});
  state.silenceTiers = new Set(['silent', 'quiet', 'vocal', 'unknown']);
  document.querySelectorAll('.silence-pill').forEach(p => {{
    p.classList.add('active'); p.classList.remove('inactive');
  }});
  state.statuses = new Set(['untriaged', 'contacted', 'in_progress', 'resolved', 'ignore']);
  document.querySelectorAll('.status-pill').forEach(p => {{
    p.classList.add('active'); p.classList.remove('inactive');
  }});
  state.clouds = new Set(CLOUDS);
  document.querySelectorAll('.cloud-pill').forEach(p => {{
    p.classList.add('active'); p.classList.remove('inactive');
  }});
  THRESHOLDS.forEach(t => {{ state.thresholds[t.key].val = t.def; }});
  document.querySelectorAll('.thresh-input, .thresh-slider').forEach(el => {{
    el.value = state.thresholds[el.dataset.key].def;
  }});
  render();
}});

// Sortable headers
document.querySelectorAll('th[data-sort]').forEach(th => {{
  th.addEventListener('click', () => {{
    const k = th.dataset.sort;
    if (state.sortKey === k) {{
      state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
    }} else {{
      state.sortKey = k;
      // Default direction: asc for composite/rank, desc for everything else
      state.sortDir = (k === 'composite' || k === 'rank' || k === 'org_name') ? 'asc' : 'desc';
    }}
    render();
  }});
}});

// Row clicks → open sidebar
document.getElementById('org-rows').addEventListener('click', e => {{
  const tr = e.target.closest('tr');
  if (!tr) return;
  openSidebar(tr.dataset.id);
}});

document.getElementById('sb-close').addEventListener('click', closeSidebar);
document.addEventListener('keydown', e => {{
  if (e.key === 'Escape' && state.selected) closeSidebar();
}});

// ── Filter sidebar collapse toggle (open by default; remembers state) ────
const FA_KEY = 'watchdog_filter_collapsed';
const fa = document.getElementById('filter-aside');
const faToggle = document.getElementById('fa-toggle');
function setCollapsed(collapsed) {{
  fa.classList.toggle('collapsed', collapsed);
  faToggle.textContent = collapsed ? '›' : '‹';
  faToggle.title = collapsed ? 'Expand filters' : 'Collapse filters';
  try {{ localStorage.setItem(FA_KEY, collapsed ? '1' : '0'); }} catch (e) {{}}
}}
// Restore prior state
try {{
  if (localStorage.getItem(FA_KEY) === '1') setCollapsed(true);
}} catch (e) {{}}
faToggle.addEventListener('click', () => setCollapsed(!fa.classList.contains('collapsed')));
// Click the collapsed-label area to expand
document.querySelector('.fa-collapsed-label').addEventListener('click', () => {{
  if (fa.classList.contains('collapsed')) setCollapsed(false);
}});
</script>
</body>
</html>
"""

    with open(path, "w") as f:
        f.write(html)


# ── Narrative + scoring loop ─────────────────────────────────────────────────

def generate_narrative(r):
    """Generate a deterministic narrative and recommendations for an org
    under the 5-signal wired-focused model."""
    sc = r["composite_score"]
    bkt = r["bucket"]
    s = r["scores"]
    ma = r.get("marvis_analysis", {})
    bp = r.get("best_practice", {})
    wsl = r.get("wired_sle") or {}
    esd = r.get("events_score_detail") or {}
    dr = r.get("drift") or {}

    # Find worst signal (ignoring any non-score auxiliary keys)
    worst_sig = min(WEIGHTS.keys(), key=lambda k: s[k])
    worst_score = s[worst_sig]

    # Top wired Marvis symptoms for prose rendering
    top_symptoms = sorted(ma.get("symptoms", {}).items(), key=lambda x: -x[1])[:3]
    symptom_str = ", ".join(f"{cnt} {sym}" for sym, cnt in top_symptoms) if top_symptoms else "none"

    # Build narrative
    parts = [f"{r['org_name']} scores {sc} ({bkt})."]

    # Primary driver — per-signal one-liner
    top_event_str = ""
    top_events = esd.get("top_events") or []
    if top_events:
        t = top_events[0]
        top_event_str = f"top event {t['type']} ({t['count']}×sev{t['severity']})"

    driver_map = {
        "sle": (f"Wired SLE at {wsl.get('score_pct', 0):.0f}% "
                f"({wsl.get('sites_with_data', 0)}/{wsl.get('total_sites', 0)} sites)"
                if wsl else "Wired SLE data unavailable"),
        "events": (f"{esd.get('raw_points_log', 0):,} log-weighted "
                   f"({esd.get('raw_points_linear', 0):,} linear) "
                   f"switch events at {esd.get('ppsd_log', 0)}/site/day "
                   f"in {esd.get('active_mode', '?')} mode"
                   + (f" — {top_event_str}" if top_event_str else "")),
        "marvis": f"{ma.get('count', 0)} wired Marvis Actions ({symptom_str})",
        "best_practice": (f"Best practice score {s['best_practice']:.0f} "
                          f"(BPDU {bp.get('bpdu_pct', 0):.0f}%, Storm {bp.get('storm_pct', 0):.0f}%, "
                          f"ProtRE {'Yes' if bp.get('protect_re') else 'No'})"),
        "drift": (f"{dr['switches_with_drift']}/{dr['total_switches']} switches with CLI drift"
                  if dr else "drift data unavailable"),
    }
    parts.append(f"Primary concern: {driver_map.get(worst_sig, worst_sig)} (scored {worst_score:.0f}).")

    r["narrative"] = " ".join(parts)

    # Recommendations — wired-focused
    recs = []
    if s["events"] < 60 and top_events:
        top_e = top_events[0]
        recs.append(
            f"Critical: Investigate {top_e['type']} — {top_e['count']:,} occurrences "
            f"contributing {top_e['contribution_linear']:,} linear / "
            f"{top_e['contribution_log']:.1f} log weighted points."
        )
    if dr and dr.get("switches_with_drift", 0) > 0 and dr.get("severity") in ("suffering", "watch"):
        recs.append(
            f"Medium: {dr['switches_with_drift']} switch(es) have CLI commits in last 7d "
            f"({dr.get('severity', 'unknown')} tier) — review config_diffs and consider "
            f"moving to template-managed config."
        )
    if ma.get("count", 0) > 10:
        recs.append(f"Medium: Triage {ma.get('count', 0)} wired Marvis Actions — top symptoms: {symptom_str}.")
    if not bp.get("protect_re"):
        recs.append("Low: Enable Protect RE in network templates.")
    if bp.get("bpdu_pct", 100) < 100:
        recs.append(f"Low: Enable BPDU guard (stp_edge) on all access port profiles — currently {bp.get('bpdu_pct', 0):.0f}%.")
    if bp.get("storm_pct", 100) < 100:
        recs.append(f"Low: Configure storm control on all access port profiles — currently {bp.get('storm_pct', 0):.0f}%.")
    vcv = vc_preprov_view(bp.get("vc_preprov_detail"))
    if vcv["runtime"] > 0:
        names = ", ".join(v.get("name") or "(unnamed)" for v in vcv["non_preprov"][:3])
        extra = f" (+{vcv['runtime'] - 3} more)" if vcv["runtime"] > 3 else ""
        recs.append(
            f"Low: {vcv['runtime']} of {vcv['checked']} checked Virtual Chassis "
            f"{'is' if vcv['runtime'] == 1 else 'are'} not preprovisioned "
            f"({names}{extra}) — member roles are runtime-elected and may "
            f"change unexpectedly on reboot. Lock current roles in switch config."
        )
    if bp.get("firmware_pct", 100) < 80:
        recs.append(f"Medium: Upgrade firmware — only {bp.get('firmware_pct', 0):.0f}% on current release (≥23.4R2-S4).")

    r["recommendations"] = recs[:6]  # cap at 6


# ── Handoff package generation ───────────────────────────────────────────────

# Composite score below this triggers handoff package creation. Above this,
# the org is considered healthy enough not to warrant per-org handoff.
HANDOFF_SCORE_THRESHOLD = 70

# Marvis symptoms with well-understood physical-layer or port-config causes —
# surfaced separately in the handoff so the Field/SE conversation can name
# the likely root cause concretely. Detection is best-effort: if Mist's symptom
# name doesn't match these strings, the symptom still shows in the general
# Marvis section, just not in this highlighted bucket.
MARVIS_LAYER1_HINT_SYMPTOMS = {
    "negotiation_incomplete": ("negotiation mismatch",
                                "Likely speed/duplex mismatch — confirm both sides "
                                "are set the same (typically both auto)."),
    "mtu_mismatch":           ("MTU mismatch",
                                "Both sides should be set to the same MTU "
                                "(typically 9100 for jumbo frames)."),
    "bad_cable":              ("cable degradation",
                                "Replace the cable; if optics are involved, "
                                "verify the SFP independently."),
}


def _slugify_org(name, org_id):
    """Filesystem-safe filename slug. Combines short org_id prefix with
    a sanitized version of the org name for human readability."""
    short_id = (org_id or "")[:8] or "noid"
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "-", (name or "unnamed")).strip("-")
    safe_name = safe_name[:50] or "unnamed"
    return f"{short_id}_{safe_name}"


def _trend_arrow(trend):
    """↑/↓/— arrow + delta text for the handoff header."""
    if trend is None:
        return "— (no prior data)"
    if trend > 0:
        return f"↑ +{trend} since last run (improving)"
    if trend < 0:
        return f"↓ {trend} since last run (degrading)"
    return "— unchanged since last run"


# ── Talking points ──────────────────────────────────────────────────
#
# Per-finding content for the guided handoff. Three layers per finding:
#
#   - why:             customer-facing risk explanation (stable, no UI refs)
#   - talking_points:  3-5 conversation prompts for the Field/SE call
#   - where:           named Mist object + docs link (no click-by-click steps)
#
# Why no step-by-step? Two reasons. First, Mist UI changes faster than this
# script gets updated; stale instructions are worse than no instructions.
# Second, the hackathon rubric asks for "suggested talking points" not
# remediation procedures — guided handoff is a conversational tool, not a
# config script in human form.
#
# Adding a new finding type: define a template here, then add a detector
# branch in extract_findings() that decides when this finding applies and
# what variables to interpolate. Keep WHY/WHERE generic enough not to need
# updates when Mist's UI shifts.
# Per-event-type guidance for the events_high talking-points card. Only
# the most common, high-severity types get a specific line; uncommon types
# fall back to generic prose at render time. Keep the lines short and
# action-shaped — they're meant to be readable inline in a card, not
# expansive remediation procedures.
EVENT_GUIDANCE = {
    # ── Severity 5 ────────────────────────────────────────────────────────
    "SW_DISCONNECTED":
        "Switch lost cloud connectivity — agent stopped checking in. "
        "Data plane may still forward. Was this planned (firmware push, "
        "reboot, ISP maintenance) or a surprise? If recurring on the "
        "same switch, check uplink stability and PoE budget if access-fed.",
    "SW_EVPN_CORE_ISOLATED":
        "EVPN core isolation: leaf lost BGP connectivity to the spine and "
        "auto-shut its CE-facing ports to prevent traffic blackholing. "
        "Find why the spine-to-spine session dropped (BGP flap, bad fiber "
        "optics, underlay path failure) — that's the conversation, not the leaf.",
    "SW_EVPN_DUPLICATE_MAC":
        "Same MAC advertised from multiple VTEPs in a campus fabric. "
        "Fabrics built before May 2025 use less-aggressive detection — "
        "consider pushing the tuned duplicate-mac-detection config "
        "(threshold 10, window 20, auto-recovery 5). Then identify the "
        "specific MAC and the VTEPs claiming it.",
    "SW_VC_PORT_DOWN":
        "Virtual Chassis fabric port down — inter-member link failed. "
        "The VC keeps running on remaining fabric links, but a degraded "
        "fabric is a precursor to a chassis split. Check which port "
        "flapped and inspect cable/optics at both ends.",
    "SW_RESTARTED":
        "Unexpected switch restart — watchdog reset, kernel panic, PSU "
        "loss, or thermal trip. Was this single-switch or did multiple "
        "restart together? Multiple = power event at the site. Single + "
        "repeat = check firmware version against known panic fixes.",
    "SW_RADIUS_SERVER_UNRESPONSIVE":
        "Switch can't reach the configured RADIUS server — 802.1X auth "
        "is failing for users on this switch. This is typically a "
        "customer-infrastructure conversation: is the RADIUS server up, "
        "reachable, and is the primary/secondary failover actually working?",
    "SW_BGP_NEIGHBOR_DOWN":
        "BGP session dropped. Which peer matters — eBGP transit is a "
        "service-provider conversation, iBGP/EVPN is internal underlay. "
        "Check holdtime expiry, authentication, and whether there was a "
        "recent maintenance window on either side.",
    "SW_OSPF_NEIGHBOR_ADJACENCY_FAILED":
        "OSPF adjacency tried to form but never completed the state "
        "machine. Almost always area ID, hello/dead timers, network "
        "type, or authentication mismatch. If both sides are Mist-managed, "
        "compare their network templates' OSPF stanzas directly.",
    "SW_OSPF_NEIGHBOR_DOWN":
        "Previously-healthy OSPF adjacency lost its hello exchange. "
        "Check whether the underlying link is up — OSPF can drop while "
        "the link reports up (one-way packet loss). Aggressive timers "
        "on a marginal link = recurring drops.",
    "SW_BFD_SESSION_DISCONNECTED":
        "BFD detected sub-second link failure — usually the early warning "
        "of a BGP/OSPF drop that follows seconds later. Treat as the same "
        "conversation as the routing-protocol event. If BFD fires but "
        "the parent stays up, suspect a flapping link.",
    "SW_IP_CONFLICT":
        "Two devices claiming the same IP. Get the conflicting IP and "
        "the two MACs claiming it. Common cause: static IP overlapping a "
        "DHCP scope, or two DHCP servers handing out the same range. "
        "One-off = end-user; recurring = DHCP infrastructure problem.",
    "SW_LLDP_DUPLICATE_CHASSIS_DETECTED":
        "Two switches advertising the same LLDP chassis ID. Usually a "
        "post-RMA cleanup gap — the replacement came pre-staged with the "
        "old device's identifier. Audit their NMS/CMDB for stale entries "
        "while you're on the call.",
    "SW_ROGUE_DHCP_SERVER_DETECTED":
        "A switch saw DHCP OFFER traffic from an unauthorized server. "
        "Get the source MAC and port — usually a consumer router or "
        "misconfigured server. Confirm DHCP snooping is enabled on access "
        "ports (the standard control for this).",

    # ── Severity 4 ────────────────────────────────────────────────────────
    "SW_LACPD_TIMEOUT":
        "LACP fast-timer expired — 3 missed heartbeats in ~3 seconds. "
        "Most common cause: this side configured fast, partner sending "
        "slow. Verify both ends agree on LACP rate before chasing "
        "harder failure modes.",
    "SW_PORT_STORM_CONTROL":
        "Storm-control tripped on a port — switch is suppressing "
        "broadcast/multicast/unknown-unicast traffic that exceeded the "
        "configured rate. Best practice: keep storm-control ENABLED on all "
        "access ports. Find the source port and the device behind it "
        "(misbehaving end device, network loop, downstream issue).",
    "SW_DDOS_PROTOCOL_VIOLATION_SET":
        "Junos DDoS protection engaged — control-plane policer tripped "
        "because traffic to the routing engine exceeded the protocol's "
        "safe rate. Which protocol (ARP, DHCP, ICMP, etc.) is the "
        "diagnostic clue. Single device flooding = find and restrict it; "
        "network-wide = security team conversation.",
    "SW_LACP_RX_STALE":
        "Switch hasn't received an LACP PDU from a partner within the "
        "timeout window — early warning of an impending bundle failure. "
        "Treat as the leading indicator of LACPD_TIMEOUT. Same root "
        "causes: confirm both sides agree on LACP rate.",
    "SW_NON_DHCP_CLIENT_DETECTED":
        "ARP inspection blocked client traffic with no entry in the DHCP "
        "snooping binding database. Either a legitimate static-IP device "
        "needing a manual binding, or a spoofing attempt. Check the "
        "source MAC and decide which.",
    "SW_VC_MASTER_CHANGED":
        "Virtual Chassis re-elected its master — usually after a member "
        "reboot or fabric port failure. Service may have hiccupped during "
        "transition. If recurring, the VC is unstable: check member "
        "firmware consistency, fabric port quality, and preprovisioning status.",
    "SW_UPGRADE_FAILED":
        "Firmware upgrade didn't complete — rollback, mid-upgrade stuck, "
        "or pre-check failure. Most common cause: not enough free storage "
        "on the switch. Repeat failures on the same device suggest storage "
        "corruption or hardware fault.",
    "SW_TIME_OUT_OF_SYNC_DETECTED":
        "Switch clock has drifted from its NTP source beyond acceptable. "
        "MAJOR cause of stats-sync issues with the Mist cloud — if the "
        "customer reports missing or stale stats, fix this first. Check "
        "NTP server reachability and stratum.",
}


FINDING_TEMPLATES = {
    "storm_control_low": {
        "label": "Storm-control coverage is low",
        "severity": "high",
        "icon": "🌊",
        "why": (
            "Storm control protects switches from broadcast, multicast, and "
            "unknown-unicast floods that can saturate switch CPUs and disrupt "
            "user traffic. Templates without storm-control configured leave "
            "every port on every connected switch exposed to a single misbehaving "
            "device taking down a whole VLAN."
        ),
        "talking_points": [
            "Has the customer experienced any broadcast storm events or "
            "unexplained network slowdowns in the last 90 days?",
            "Are there any storm-source devices in their environment "
            "(legacy gear, misconfigured load balancers, looped patch cables)?",
            "Confirm they're open to enabling storm-control on the standard "
            "switch template — it covers all current and future sites in one change.",
            "Ask if they have a maintenance window preference; storm-control "
            "applies on next config push, no port flap.",
        ],
        "where": (
            "Storm-control is set per port-profile on the switch template. "
            "Mist docs: <a href=\"https://www.mist.com/documentation/storm-control/\" "
            "target=\"_blank\" rel=\"noopener\">Storm Control configuration</a>."
        ),
    },
    "bpdu_guard_low": {
        "label": "BPDU guard coverage is low",
        "severity": "high",
        "icon": "🛡️",
        "why": (
            "BPDU guard prevents an end-user device or rogue switch plugged "
            "into an access port from injecting spanning-tree BPDUs, which can "
            "trigger topology changes and partition the network. Without it, "
            "a misconfigured printer or unmanaged switch in a meeting room can "
            "cause site-wide outages."
        ),
        "talking_points": [
            "Have they ever traced a network event to a rogue switch or "
            "looped patch cable in an end-user space?",
            "Confirm their security/governance team's posture on edge-port "
            "protections — this is usually an easy yes for them.",
            "Recommend enabling BPDU guard on all access port-profiles. "
            "Trunk ports stay unaffected.",
            "If they're nervous about it, propose a phased rollout — start "
            "with one template, validate for two weeks, expand.",
        ],
        "where": (
            "BPDU guard is enabled per port-profile on the switch template "
            "via the STP Edge setting. Mist docs: "
            "<a href=\"https://www.mist.com/documentation/stp-edge-port-bpdu-guard/\" "
            "target=\"_blank\" rel=\"noopener\">STP Edge / BPDU guard</a>."
        ),
    },
    "protect_re_low": {
        "label": "Protect-RE coverage is low",
        "severity": "high",
        "icon": "🔒",
        "why": (
            "Protect-RE shields the Routing Engine from high-rate control-plane "
            "traffic — DHCP storms, ARP floods, multicast surges. Without it, "
            "a single bad device can spike RE CPU and cause management plane "
            "instability, dropped control-plane sessions, and slow Mist agent "
            "telemetry."
        ),
        "talking_points": [
            "Have they seen any switches go unreachable in Mist while still "
            "passing data traffic? That's classic RE saturation.",
            "This is a defensive setting with no operational downside — "
            "easy template-level change.",
            "Ask if they have anything that legitimately generates very high "
            "control-plane rates (security scanners, broadcast probes). Rare, "
            "but worth knowing before rollout.",
        ],
        "where": (
            "Protect-RE is configured on the switch template. Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/topics/topic-map/configure-protection-of-re.html\" "
            "target=\"_blank\" rel=\"noopener\">Configure Protection of the Routing Engine</a>."
        ),
    },
    "vmac_low": {
        "label": "Virtual Chassis using member-MAC device ID",
        "severity": "medium",
        "icon": "🔁",
        "why": (
            "When a Virtual Chassis is identified by one member's MAC address, "
            "Mist's representation of the VC is pinned to that one physical "
            "switch. Replacing or removing that member can create "
            "inconsistencies in how the VC is represented in the cloud and "
            "potentially disrupt connectivity. A virtual device ID (starts "
            "with 0200) decouples Mist's view from any specific member, "
            "making future replacements and role changes cleaner and safer."
        ),
        "talking_points": [
            "Has the customer had any awkward RMA experiences where the VC "
            "looked different in Mist after a member swap? That's the symptom "
            "this fixes.",
            "Conversion is non-disruptive — no data-plane impact, switching "
            "continues uninterrupted while it runs.",
            "Note one trade-off: converting permanently erases the events and "
            "stats stored for that VC's previous device ID. Customers who "
            "care about historical telemetry should know this up front.",
            "After conversion, the VC may briefly show as disconnected in Mist "
            "and reconnects automatically within a few minutes — set the "
            "expectation before they see the blip.",
        ],
        "where": (
            "Convert from the Modify Virtual Chassis page on the switch "
            "details view. Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/topics/topic-map/modify-vc-preprovisioned.html#task_gz5_11t_fgc\" "
            "target=\"_blank\" rel=\"noopener\">Convert a Virtual Chassis to "
            "Use a Virtual Device ID</a>."
        ),
    },
    "firmware_outdated": {
        "label": "Firmware is behind the recommended baseline",
        "severity": "medium",
        "icon": "💾",
        "why": (
            "Outdated firmware misses bug fixes, security patches, and feature "
            "support that newer Mist features depend on. Some Marvis remediation "
            "actions and SLE classifiers require minimum firmware levels to "
            "report accurately."
        ),
        "talking_points": [
            "Upgrade by following the **Suggested** version shown in the "
            "Mist cloud — it's the validated baseline for this hardware and "
            "release line, not just the newest available.",
            "Ask about their change-management process for firmware — some "
            "customers wait for major versions, others patch on a schedule.",
            "Confirm whether they have a maintenance window cadence. Mist "
            "supports staged upgrades by site/template to reduce blast radius.",
            "Note any specific bug fixes or features in the Suggested version "
            "that would benefit them (escalation history is a good place to look).",
            "Don't push hard — firmware upgrades are operationally sensitive. "
            "Plant the seed and follow up at next QBR.",
        ],
        "where": (
            "Firmware version is set per switch or per template. "
            "Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/topics/topic-map/switch-upgrade-map.html#id_dbg_4mh_y2c\" "
            "target=\"_blank\" rel=\"noopener\">Switch firmware upgrade</a>."
        ),
    },
    "vc_preprov_low": {
        "label": "Virtual chassis members not pre-provisioned",
        "severity": "medium",
        "icon": "⛓️",
        "why": (
            "Virtual chassis pre-provisioning explicitly assigns each member "
            "switch a role and a slot in the VC, so replacements come up in "
            "the correct slot without RMA-induced renumbering. Without it, "
            "a switch swap can shuffle slot IDs and break port-profile bindings."
        ),
        "talking_points": [
            "Have they had any RMA experiences where ports moved or interfaces "
            "renumbered after a replacement? That's the pre-provisioning gap.",
            "This is a one-time configuration per VC; no recurring overhead.",
            "If they're standing up new VCs, pre-provisioning during onboarding "
            "is the easy win. Existing VCs can be retrofitted in a maintenance window.",
        ],
        "where": (
            "VC pre-provisioning is set per device in the org. "
            "Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/topics/topic-map/modify-vc-preprovisioned.html#task_gdv_n11_ggc\" "
            "target=\"_blank\" rel=\"noopener\">Preprovision a Virtual Chassis</a>."
        ),
    },
    "drift_active": {
        "label": "Operator-driven config drift detected",
        "severity": "high",
        "icon": "⚡",
        "why": (
            "CLI commits in the last 7 days mean someone is making config "
            "changes outside of Mist templates. This is the strongest renewal-"
            "risk signal we have: the operator no longer trusts (or knows how "
            "to use) the centralized config model. Drifted switches also break "
            "the audit trail and complicate troubleshooting."
        ),
        "talking_points": [
            "Don't ask 'why are you drifting' — ask 'what are you trying to "
            "accomplish that the template doesn't support?'",
            "Common reasons: missing port-profile flexibility, ad-hoc VLAN "
            "needs, urgent customer change. All of these have template-level "
            "solutions if the operator knows how.",
            "Offer a 30-min refresher on the template model and how to extend "
            "it without dropping to CLI. This often fixes the root cause.",
            "Identify whether the same operator is making most of the changes "
            "(name + commit time are in the handoff). Train one, fix many.",
        ],
        "where": (
            "Drift details (switch + operator + commit time + full diff) "
            "are in the Diagnostics tab. CLI commits originate via the "
            "Mist remote-shell mechanism. Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/topics/concept/remote-shell.html\" "
            "target=\"_blank\" rel=\"noopener\">Remote Shell</a>."
        ),
    },
    "marvis_high_volume": {
        "label": "High Marvis Action volume",
        "severity": "high",
        "icon": "🤖",
        "why": (
            "Marvis Actions flag specific switch/port issues with high "
            "confidence — bad cable, port flap, negotiation incomplete, "
            "missing VLAN. A high count means there are real, identifiable "
            "physical-layer problems the customer hasn't acted on. Each "
            "untouched Action is a known fix sitting on the shelf."
        ),
        "talking_points": [
            "Does the customer have a named owner for Marvis Actions, or are "
            "they orphaned? Owner gap is the #1 reason these pile up.",
            "Walk through the top 2-3 symptom categories with them in the call. "
            "Show how trivial the fix is for one bad cable.",
            "If they have hundreds of actions, propose a one-off cleanup "
            "session — work through them together in 90 minutes.",
            "Offer to set up a recurring Marvis Actions review (15 min weekly) "
            "as part of their NOC workflow.",
        ],
        "where": (
            "Top Marvis symptoms for this org are in the Diagnostics tab. "
            "Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-aiops/topics/concept/marvis-actions-switches.html\" "
            "target=\"_blank\" rel=\"noopener\">Marvis Actions for Switches</a>."
        ),
    },
    "sle_wired_degraded": {
        "label": "Wired SLE block degraded",
        "severity": "high",
        "icon": "📉",
        "why": (
            "Wired SLEs measure the wired client experience — not just whether "
            "devices are up, but the quality of clients connecting and passing "
            "traffic. The four blocks each surface a different pain point: "
            "**Successful Connect** tracks 802.1X auth and DHCP outcomes "
            "(clients trying to get on the network); **Throughput** tracks "
            "post-connection traffic flow and link health (cable issues, "
            "negotiation failures, storm-control drops); **Switch Bandwidth** "
            "tracks queue drops indicating capacity pressure; **Switch Health** "
            "tracks the platform itself (CPU, memory, temperature, table "
            "capacity). A degraded block is a real user-impacting issue with "
            "classifiers and sub-classifiers that point at the root cause."
        ),
        "talking_points": [
            "Walk through which SLE block is degraded — the impact story is "
            "different for each. Successful Connect is auth/onboarding pain; "
            "Throughput is forwarding pain; Switch Health is platform stress.",
            "Drill into the classifiers and sub-classifiers in the Mist UI "
            "during the call. The Affected Items tab tells you exactly which "
            "interfaces and clients contributed to the failures — concrete "
            "evidence beats abstract scores.",
            "Ask whether they've set up RADIUS / DHCP snooping correctly if "
            "Successful Connect is the issue. Misconfigured port profiles "
            "(missing STP Edge, no DHCP snooping) often masquerade as platform "
            "problems.",
            "If Switch Health is the degraded block, ask about environmental "
            "factors — wiring closet temperature, undersized power, optic age. "
            "Often it's not the switch, it's the room.",
            "If the SLE drop is recent, ask what changed in the last 7–30 days: "
            "firmware, device additions, port profile changes.",
        ],
        "where": (
            "Wired SLE dashboard: Monitor → Service Levels → Wired. "
            "Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-wired/shared-content/topics/topic-map/wired-sle.html\" "
            "target=\"_blank\" rel=\"noopener\">Wired SLEs</a>."
        ),
    },
    "silently_suffering": {
        "label": "Silently suffering — degraded AND not engaging",
        "severity": "critical",
        "icon": "🔇",
        "why": (
            "This org's composite score is below Healthy AND they have no "
            "tickets, no Marvis Action engagement, and no webhooks. They're "
            "experiencing real network problems but nobody's talking to us "
            "about them. These customers churn quietly — the renewal risk is "
            "high and we don't see it coming."
        ),
        "talking_points": [
            "This is a first-touch call. Don't lead with findings; lead with "
            "'how are things going, what's working, what's annoying you?'",
            "Listen for friction points before bringing up the diagnostic data. "
            "If they don't surface the network problems, ask about specific "
            "symptoms (slow Wi-Fi handoffs, port issues, after-hours alerts).",
            "Establish a regular cadence — even a 15-min monthly check-in "
            "moves them out of 'silent.'",
            "Get a named contact for Marvis Action ownership before the call ends. "
            "That single change recovers most of the silence signal.",
        ],
        "where": (
            "Silent engagement is computed from ticket count, Marvis "
            "engagement, and webhook configuration. See engagement detail "
            "in the Diagnostics tab."
        ),
    },
    "events_high": {
        "label": "High switch-event volume (severity 3-5)",
        "severity": "high",
        "icon": "📊",
        "why": (
            "Severity 3-5 switch events include disconnects, BGP neighbor "
            "drops, restarts, and other operational anomalies. Sustained high "
            "volume means switches are seeing repeated stress events — even "
            "if they're not breaking outright, the customer's network is "
            "noisy and that noise often precedes failure."
        ),
        # The first 1-3 talking points are PREPENDED at extract time with
        # event-specific guidance for the top 3 events by count in this org.
        # These generic ones follow as fallback conversation prompts.
        "talking_points": [
            "Ask whether their NOC sees these events. If yes, what's their "
            "response process? If no, why aren't webhooks/syslog set up?",
            "Walk through the top types in the Diagnostics tab on the call. "
            "Concrete event names beat abstract scores every time.",
            "If the top event is BGP/OSPF-related, this is likely a routing "
            "conversation involving the customer's network team, not just switch ops.",
        ],
        "where": (
            "Top event types by severity-weighted contribution are in "
            "the Diagnostics tab."
        ),
    },
    "no_marvis_engagement": {
        "label": "No Marvis Action engagement",
        "severity": "medium",
        "icon": "🙈",
        "why": (
            "Marvis Actions are being generated but the customer isn't acting "
            "on them or marking them. This typically means they don't have "
            "operational visibility into Marvis (no one looks at it), no "
            "ownership (no one's job), or they don't trust the recommendations."
        ),
        "talking_points": [
            "Ask who owns Marvis Actions in their org. If the answer is "
            "'no one,' that's the conversation.",
            "Show them one specific Action you'd act on if you ran their "
            "NOC. Concrete > abstract every time.",
            "If trust is the issue, ask what would make them more confident — "
            "validation history, source data, peer references?",
            "Offer a 30-min training session for their team on how Marvis "
            "Actions surface and how to triage them.",
        ],
        "where": (
            "Engagement signal is in the Diagnostics tab under 'Marvis "
            "engagement.' Mist docs: "
            "<a href=\"https://www.juniper.net/documentation/us/en/software/mist/mist-aiops/topics/concept/marvis-actions-switches.html\" "
            "target=\"_blank\" rel=\"noopener\">Marvis Actions for Switches</a>."
        ),
    },
}


def extract_findings(r):
    """
    Walk an org's result dict and emit applicable findings with severity.

    Returns a list of dicts:
        {"key": str, "label": str, "severity": str, "icon": str,
         "why": str, "talking_points": [str], "where": str,
         "detail": str (optional, finding-specific data shown inline)}

    Ordered by severity (critical → high → medium) then by detection order.
    Detection thresholds match the per-finding template intent — e.g. a BP
    metric below 50% is "low coverage," not just below 100%.
    """
    findings = []
    bp = (r.get("best_practice") or {})
    sle = (r.get("wired_sle") or {})
    drift = (r.get("drift") or {})
    marvis = (r.get("marvis_analysis") or {})
    silence = (r.get("silence") or {})
    composite = r.get("composite_score", 100)
    scores = r.get("scores") or {}

    def _add(key, detail=None):
        tpl = FINDING_TEMPLATES.get(key)
        if not tpl:
            return
        item = dict(tpl)  # shallow copy is fine — we don't mutate nested lists
        item["key"] = key
        if detail:
            item["detail"] = detail
        findings.append(item)

    # --- Critical-severity (composite-driven) ---
    # Silently suffering is the meta-finding: bad scores + no engagement.
    # Threshold matches the bucket-Critical boundary (composite < 40) so
    # the talking-points card only fires for the worst-of-the-worst silent
    # orgs. Watch-tier silent orgs are visible in the table with the silent
    # icon, but they don't get a meta-finding card — the per-signal cards
    # carry the conversation.
    if (silence.get("tier") == "silent") and composite < 40:
        _add("silently_suffering")

    # --- High-severity findings ---
    # BP coverage gaps below 50% — material risk, easy fix.
    # Compare against None explicitly: `(value or 100) < 50` would
    # incorrectly skip orgs scoring exactly 0% (since `0 or 100 == 100`),
    # which is the worst case and the one we MOST need to surface.
    storm_pct = bp.get("storm_pct")
    if storm_pct is not None and storm_pct < 50:
        _add("storm_control_low", f"Current coverage: {storm_pct}%")
    bpdu_pct = bp.get("bpdu_pct")
    if bpdu_pct is not None and bpdu_pct < 50:
        _add("bpdu_guard_low", f"Current coverage: {bpdu_pct}%")
    protect_re_pct = bp.get("protect_re_pct")
    if protect_re_pct is not None and protect_re_pct < 50:
        _add("protect_re_low", f"Current coverage: {protect_re_pct}%")

    # Drift: any switch with CLI commits in last 7d is worth flagging.
    if (drift.get("switches_with_drift") or 0) > 0:
        n = drift["switches_with_drift"]
        total = drift.get("total_switches", 0)
        _add("drift_active", f"{n} of {total} switches with CLI commits in last 7d")

    # Wired SLE degraded — check all four blocks (Successful Connect,
    # Throughput, Switch Bandwidth, Switch Health). Surface the lowest
    # one in the detail so the Field user sees which dimension is hurting.
    # 80% threshold matches the existing convention.
    sle_metrics = sle.get("metrics") or {}
    sle_block_labels = {
        "switch-stc-v4":       "Successful Connect",
        "switch-throughput":   "Throughput",
        "switch-bandwidth-v2": "Switch Bandwidth",
        "switch-health-v2":    "Switch Health",
    }
    degraded_blocks = []
    for key, label in sle_block_labels.items():
        v = sle_metrics.get(key)
        if v is not None and v < 80:
            degraded_blocks.append((label, v))
    if degraded_blocks:
        # Sort worst-first so the headline number is the most degraded block.
        degraded_blocks.sort(key=lambda kv: kv[1])
        if len(degraded_blocks) == 1:
            label, v = degraded_blocks[0]
            detail = f"{label}: {v:.0f}%"
        else:
            detail = " · ".join(f"{l}: {v:.0f}%" for l, v in degraded_blocks)
        _add("sle_wired_degraded", detail)

    # High Marvis Action count — score signal AND volume signal.
    # Threshold of 50 catches the heavy-tail orgs without flagging quiet ones.
    if (marvis.get("count") or 0) > 50:
        _add("marvis_high_volume", f"{marvis['count']} actions across wired + layer-1 categories")

    # High events score is inverse — low score means lots of bad events.
    # Same `is not None` pattern: `(0 or 100)` is 100, which would mask
    # the worst orgs.
    events_score = scores.get("events")
    if events_score is not None and events_score < 40:
        # Pull top 3 events for this org BY COUNT (not by contribution).
        # Counts speak directly to customer experience — 1,240 disconnects
        # is a more visceral conversation starter than a contribution score.
        # events_score_detail.top_events is already a list of {type, count,
        # severity, contribution_*} dicts; we just re-sort by count desc.
        esd = r.get("events_score_detail") or {}
        all_top = esd.get("top_events") or []
        # Defensive: filter out malformed entries, then sort by count desc.
        scored = [e for e in all_top
                  if isinstance(e, dict) and e.get("type") and e.get("count") is not None]
        scored.sort(key=lambda e: e.get("count") or 0, reverse=True)
        top3 = scored[:3]

        # Detail line: compact, readable comma-list of "TYPE (count)".
        if top3:
            detail_parts = [f"{format_event_label(e['type'])} ({e['count']:,})" for e in top3]
            detail = f"Events score: {events_score:.0f}/100 · Top: " + ", ".join(detail_parts)
        else:
            detail = f"Events score: {events_score:.0f}/100 (lower is worse)"

        # Add the base template, then specialize per-org. We deep-copy the
        # talking_points list so the original template stays unmodified
        # (later orgs in the same run get the unmodified template).
        _add("events_high", detail)
        if top3:
            # Find the finding we just added (always last in the list since
            # _add appends) and customize its talking_points.
            finding = findings[-1]
            specific_lines = []
            for e in top3:
                etype = e["type"]
                count = e["count"]
                display = format_event_label(etype)
                guidance = EVENT_GUIDANCE.get(etype)
                if guidance:
                    specific_lines.append(
                        f"**{display}** ({count:,} events): {guidance}"
                    )
                else:
                    # Fallback for events not in our map — still name them.
                    specific_lines.append(
                        f"**{display}** ({count:,} events): not a commonly "
                        f"surfaced type — investigate this org's specific pattern."
                    )
            # Prepend the event-specific lines so they appear FIRST in the card.
            finding["talking_points"] = specific_lines + list(finding["talking_points"])

    # --- Medium-severity findings ---
    vmac_pct = bp.get("vmac_pct")
    if vmac_pct is not None and vmac_pct < 50:
        _add("vmac_low", f"Current coverage: {vmac_pct}%")
    firmware_pct = bp.get("firmware_pct")
    if firmware_pct is not None and firmware_pct < 70:
        _add("firmware_outdated", f"Current coverage: {firmware_pct}%")
    vc_preprov_pct = bp.get("vc_preprov_pct")
    if vc_preprov_pct is not None and vc_preprov_pct < 70:
        _add("vc_preprov_low", f"Current coverage: {vc_preprov_pct}%")

    # Marvis engagement gap — only flag if there ARE actions AND no engagement.
    # An org with 0 actions and 0 engagement isn't a problem, it's just quiet.
    marvis_e = r.get("marvis_engagement") or {}
    if (marvis.get("count") or 0) > 10:
        engagement = marvis_e.get("engagement_pct")
        if engagement is not None and engagement < 5:
            _add("no_marvis_engagement",
                 f"{marvis['count']} actions, {engagement:.1f}% engagement")

    # Sort: severity tier first (critical > high > medium), preserve
    # insertion order within each tier.
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f.get("severity", "low"), 9))
    return findings


def _render_talking_points_html(findings):
    """Render the findings list as the Talking Points tab HTML."""
    import html as _html  # local import matches the build_html_report pattern
    import re as _re

    def _strip_md_bold(s):
        """Remove markdown bold (**text**) markers. The source text is shared
        with the markdown export, where ** renders as bold; in HTML the
        markers would appear literally after escape. We strip rather than
        translate to <strong> to avoid any HTML-injection risk from the
        template content."""
        return _re.sub(r"\*\*(.+?)\*\*", r"\1", s or "")

    if not findings:
        return (
            '<div class="tp-empty">'
            '<p>No specific talking points generated for this org.</p>'
            '<p class="tp-empty-sub">All measured findings are within healthy ranges. '
            'A general check-in call is the right move — ask about their roadmap, '
            'satisfaction, and what they\'d want from Mist over the next quarter.</p>'
            '</div>'
        )
    cards = []
    for f in findings:
        sev = f.get("severity", "medium")
        detail_line = (f'<div class="tp-detail">{_html.escape(f["detail"])}</div>'
                       if f.get("detail") else "")
        tp_items = "".join(
            f'<li>{_html.escape(_strip_md_bold(t))}</li>'
            for t in f.get("talking_points", [])
        )
        # `where` is rendered as raw HTML (contains links from the template);
        # template content is author-controlled, not user input.
        where_html = f.get("where", "")
        cards.append(f'''
        <div class="tp-card tp-sev-{sev}">
          <div class="tp-card-header">
            <span class="tp-icon">{f.get("icon", "•")}</span>
            <span class="tp-label">{_html.escape(f["label"])}</span>
            <span class="tp-sev-chip tp-sev-{sev}-chip">{sev}</span>
          </div>
          {detail_line}
          <div class="tp-section">
            <div class="tp-section-label">Why this matters</div>
            <p class="tp-why">{_html.escape(_strip_md_bold(f["why"]))}</p>
          </div>
          <div class="tp-section">
            <div class="tp-section-label">Talking points</div>
            <ul class="tp-list">{tp_items}</ul>
          </div>
          <div class="tp-section">
            <div class="tp-section-label">Where in Mist</div>
            <p class="tp-where">{where_html}</p>
          </div>
        </div>''')
    return '<div class="tp-list-wrap">' + "".join(cards) + '</div>'


def _render_talking_points_markdown(findings):
    """Markdown version of the talking points, for the copy-as-markdown export."""
    if not findings:
        return ""
    lines = ["", "## Talking points", ""]
    for f in findings:
        lines.append(f'### {f.get("icon", "")} {f["label"]}  _(severity: {f.get("severity", "?")})_')
        if f.get("detail"):
            lines.append(f'_{f["detail"]}_')
        lines.append("")
        lines.append("**Why this matters**")
        lines.append("")
        lines.append(f["why"])
        lines.append("")
        lines.append("**Talking points**")
        lines.append("")
        for t in f.get("talking_points", []):
            lines.append(f"- {t}")
        lines.append("")
        lines.append("**Where in Mist**")
        lines.append("")
        # Strip HTML from the `where` field for markdown output
        import re as _re
        where_text = _re.sub(r"<[^>]+>", "", f.get("where", ""))
        lines.append(where_text)
        lines.append("")
    return "\n".join(lines)


def _build_handoff_markdown(r):
    """Build a single org's handoff markdown.

    Two top-level sections:
      1. Best-practice gaps — template-level posture findings
      2. Manual review — drift, SLE classifier issues, top events,
         Marvis hints (MTU/negotiation/cable)

    All recommendations are conversational/advisory. Talking-point prompts
    for each finding are appended separately by _render_talking_points_markdown
    when the copy-as-markdown button is used.
    """
    org_name = r.get("org_name", "(unnamed)")
    org_id = r.get("org_id", "")
    score = r.get("composite_score", 0)
    bucket = r.get("bucket", "")
    trend = r.get("score_trend")
    scores = r.get("scores", {})
    bp = r.get("best_practice", {}) or {}
    dr = r.get("drift") or {}
    ma = r.get("marvis_analysis", {}) or {}
    esd = r.get("events_score_detail", {}) or {}
    wsl = r.get("wired_sle") or {}
    narrative = (r.get("narrative") or "").strip()

    lines = []

    # ── Header ──
    lines.append(f"# Customer Health Handoff: {org_name}")
    lines.append("")
    lines.append(f"- **Org ID**: `{org_id}`")
    lines.append(f"- **Composite Score**: **{score}/100** ({bucket})")
    lines.append(f"- **Trend**: {_trend_arrow(trend)}")
    lines.append(f"- **Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    lines.append(f"- **Inventory**: {r.get('num_devices', 0):,} devices "
                 f"across {r.get('num_sites', 0)} sites")
    lines.append("")
    lines.append(f"- **Signal scores**: SLE {scores.get('sle', 0):.0f} · "
                 f"Events {scores.get('events', 0):.0f} · "
                 f"Marvis {scores.get('marvis', 0):.0f} · "
                 f"Best Practice {scores.get('best_practice', 0):.0f} · "
                 f"Drift {scores.get('drift', 0):.0f}")
    lines.append("")

    # ── Why this customer needs attention ──
    lines.append("## Why this customer needs attention")
    lines.append("")
    if narrative:
        # Strip "X scores Y (bucket)." prefix that's redundant in this context
        nar = narrative
        parts = nar.split(". ", 1)
        if len(parts) == 2 and parts[0].endswith(")"):
            nar = parts[1]
        lines.append(nar)
    else:
        lines.append(f"This org's composite score is {score}/100 "
                     f"({bucket} bucket). Review the findings below.")
    lines.append("")

    # ── Engagement signal ──
    # Surfaces whether the customer is silently suffering or vocally
    # engaged. SE should triage this BEFORE the technical findings —
    # vocally suffering customers may already be in flight with TAC.
    silence = r.get("silence") or {}
    tickets = r.get("tickets") or {}
    marvis_e = r.get("marvis_engagement") or {}
    webhooks = r.get("webhooks") or {}
    tier = silence.get("tier", "unknown")
    if tier != "unknown":
        tier_headline = {
            "silent": "**🔇 Silent customer** — no support engagement detected. "
                      "This customer has problems but isn't asking for help. "
                      "Reach out proactively.",
            "quiet":  "**🔉 Quiet customer** — limited support engagement. "
                      "Some signal that they're partially aware, but not fully engaged.",
            "vocal":  "**🔊 Vocal customer** — actively engaged with support. "
                      "Likely already in flight with TAC. Coordinate before reaching out.",
        }.get(tier, "")
        lines.append("## Engagement signal")
        lines.append("")
        if tier_headline:
            lines.append(tier_headline)
            lines.append("")

        # Per-channel detail
        lines.append("**Channel breakdown:**")
        lines.append("")
        # Tickets
        if tickets.get("error"):
            lines.append(f"- **Support tickets**: error fetching ticket data ({tickets['error']})")
        else:
            tk_total = tickets.get("total", 0)
            tk_open  = tickets.get("open", 0)
            tk_w     = tickets.get("window_days", 30)
            tk_7d    = tickets.get("total_7d", 0)
            tk_7d_open = tickets.get("open_7d", 0)
            lines.append(f"- **Support tickets** ({tk_w}d): {tk_total} total, {tk_open} still open "
                         f"· last 7d: {tk_7d} total, {tk_7d_open} open")
            for subj in (tickets.get("top_subjects") or [])[:3]:
                lines.append(f"   - _{subj}_")
        # Webhooks
        if webhooks.get("error"):
            lines.append(f"- **Webhooks configured**: error fetching webhook config")
        else:
            wh_e = webhooks.get("enabled", 0)
            wh_t = webhooks.get("total", 0)
            topics = webhooks.get("topics_covered") or []
            if wh_e == 0:
                lines.append(f"- **Webhooks configured**: none enabled — no automated alerts going anywhere")
            else:
                lines.append(f"- **Webhooks configured**: {wh_e} of {wh_t} enabled, "
                             f"covering: {', '.join(topics) if topics else 'no topics'}")
        lines.append("")

    # ── Best-practice gaps section ──
    # Template-level configuration shortfalls. Each one is a conversation
    # topic for the customer, not an automatic remediation — the Talking
    # Points tab in the sidebar surfaces the conversational framing.
    bp_gap_items = []
    if bp.get("bpdu_pct", 100) < 100:
        bp_gap_items.append(
            f"**BPDU guard missing on {100 - bp.get('bpdu_pct', 100):.0f}% of "
            f"access ports.** Currently {bp.get('bpdu_pct', 0):.0f}% of access "
            f"port profiles have stp_edge enabled. Goal: 100%."
        )
    if bp.get("storm_pct", 100) < 100:
        bp_gap_items.append(
            f"**Storm control missing on {100 - bp.get('storm_pct', 100):.0f}% "
            f"of access ports.** Currently {bp.get('storm_pct', 0):.0f}% of "
            f"access port profiles have storm_control configured. Goal: 100%."
        )
    if not bp.get("protect_re"):
        bp_gap_items.append(
            "**Protect-RE not enabled** on the network template. Enables "
            "control-plane policer protection — defensive only, no traffic "
            "impact."
        )
    vc_detail = bp.get("vc_preprov_detail") or {}
    vc_total_in_org = vc_detail.get("vc_total", 0)
    vc_runtime = vc_detail.get("vc_runtime_elected", 0)
    vmac_pct = bp.get("vmac_pct", 100)
    if vc_total_in_org > 0 and vmac_pct < 100:
        bp_gap_items.append(
            f"**vMAC not enabled on {100 - vmac_pct:.0f}% of Virtual Chassis.** "
            f"Currently {vmac_pct:.0f}% of VCs use a virtual MAC. "
            f"vMAC keeps the VC's MAC stable through master changes."
        )

    lines.append("## Best-practice gaps")
    lines.append("")
    if bp_gap_items:
        lines.append(
            "Template-level configuration gaps. Each one is addressed in the "
            "**Talking points** tab of this handoff with conversational prompts "
            "and a pointer to the relevant Mist setting. Bring these up in a "
            "scheduled change-management conversation with the customer."
        )
        lines.append("")
        for item in bp_gap_items:
            lines.append(f"- {item}")
        lines.append("")
    else:
        lines.append("_No best-practice gaps detected._")
        lines.append("")

    # ── Manual review section ──
    lines.append("## Manual review")
    lines.append("")

    # ── Drift findings (CLI commits in last 7 days) ──
    drifted = dr.get("drifted_switches") or []
    if drifted:
        lines.append(f"### Config drift — CLI commits ({len(drifted)} switch{'es' if len(drifted) != 1 else ''})")
        lines.append("")
        lines.append("The switches below have CLI commits in the last 7 days — config "
                     "made directly on the device rather than via Mist templates. Review "
                     "the diff. If unintended, rollback on the device with:")
        lines.append("")
        lines.append("```")
        lines.append("> configure")
        lines.append("# rollback 1")
        lines.append("# commit and-quit")
        lines.append("```")
        lines.append("")
        for finding in drifted:
            lines.append(f"#### {finding.get('name', '(unnamed)')} "
                         f"at {finding.get('site_name', '')}")
            lines.append("")
            lines.append(f"- Commit by `{finding.get('commit_user', '')}` "
                         f"at {finding.get('commit_time', '')}")
            comment = finding.get("commit_comment", "")
            if comment:
                lines.append(f"- Commit comment: {comment}")
            diff = (finding.get("config_diff") or "").strip()
            if diff:
                lines.append("")
                lines.append("```diff")
                lines.append(diff)
                lines.append("```")
            else:
                lines.append("- _(No config_diff captured for this commit)_")
            lines.append("")

    # ── Marvis layer-1 / link hint symptoms ──
    symptoms = ma.get("symptoms") or {}
    layer1_hint_items = []
    for symptom, count in symptoms.items():
        if symptom in MARVIS_LAYER1_HINT_SYMPTOMS and count > 0:
            label, action = MARVIS_LAYER1_HINT_SYMPTOMS[symptom]
            layer1_hint_items.append((symptom, count, label, action))
    if layer1_hint_items:
        lines.append("### Marvis layer-1 / link hints")
        lines.append("")
        lines.append("These symptoms typically point at physical-layer or port "
                     "config causes. Each one needs per-port investigation by the "
                     "operator before any change is made.")
        lines.append("")
        for symptom, count, label, action in layer1_hint_items:
            lines.append(f"- **{label}** ({count} interface{'s' if count != 1 else ''} "
                         f"flagged · symptom `{symptom}`): {action}")
        lines.append("")

    # ── SLE degraded sites/classifiers (when present) ──
    site_findings = wsl.get("site_findings") if wsl else None
    if site_findings:
        # site_findings is a list of dicts with site_id, metric, value, classifiers.
        # We resolve site_id → name via the org-level site_names mapping
        # (fetched at collection time). Falls back to the 8-char id if the
        # name isn't available — same behavior as the dashboard sidebar.
        site_names = r.get("site_names") or {}
        n = len(site_findings)
        shown = site_findings[:10]
        lines.append(f"### Degraded SLE site/metric findings "
                     f"({n} total{', showing top 10' if n > 10 else ''})")
        lines.append("")
        for sf in shown:
            sid = sf.get("site_id", "")
            site_label = format_site(sid, site_names) or sf.get("site_name") or "(unknown site)"
            metric = sf.get("metric", "")
            value = sf.get("value", 0)
            classifiers = sf.get("top_classifiers") or []
            cls_str = f" · top classifier: `{', '.join(classifiers[:3])}`" if classifiers else ""
            lines.append(f"- **{site_label}** — {metric} at {value:.2f}{cls_str}")
        lines.append("")

    # ── Top event findings (high-volume penalty) ──
    high_vol = esd.get("high_vol_event_types") or []
    if high_vol:
        # Filter to penalty > 0 (sev 4/5 and sev 2/3); skip noise-only sev 1
        scored_high_vol = [hv for hv in high_vol if hv.get("penalty", 0) > 0]
        if scored_high_vol:
            lines.append(f"### High-volume event types ({len(scored_high_vol)})")
            lines.append("")
            lines.append("Each of these event types fired at least 1,000 times in 7 days. "
                         "Patterns at this volume usually point at a root cause that "
                         "applies to many devices — worth investigating before triaging "
                         "individual occurrences.")
            lines.append("")
            for hv in scored_high_vol[:10]:
                lines.append(f"- `{hv['type']}` (sev {hv['severity']}) — "
                             f"{hv['count']:,} occurrences · −{hv['penalty']} score penalty")
            lines.append("")

    # ── Firmware recommendation ──
    fw_pct = bp.get("firmware_pct", 100)
    if fw_pct < 80:
        lines.append("### Firmware upgrade recommendation")
        lines.append("")
        lines.append(f"Only {fw_pct:.0f}% of switches are on the current firmware "
                     f"baseline. Firmware upgrades trigger reloads and require operator "
                     f"scheduling — coordinate with the customer for a maintenance window. "
                     f"The **Talking points** tab has prompts for this conversation.")
        lines.append("")

    # ── VC preprov recommendation ──
    vcv = vc_preprov_view(vc_detail)
    if vcv["runtime"] > 0:
        n_rt = vcv["runtime"]
        n_total = vcv["checked"]
        lines.append("### Virtual Chassis preprovisioning recommendation")
        lines.append("")
        lines.append(f"{n_rt} of {n_total} checked VCs are not preprovisioned — member roles "
                     f"are runtime-elected and may change unexpectedly on reboot. "
                     f"Recommend the customer lock current roles via the switch "
                     f"template; see the **Talking points** section for "
                     f"conversation prompts.")
        lines.append("")
        hsites = r.get("site_names") or {}
        for vc in vcv["non_preprov"]:
            lines.append(f"- `{vc.get('name', '(unnamed)')}` — "
                         f"{format_site(vc.get('site_id', ''), hsites)}, "
                         f"{vc.get('member_count', 0)}-member {vc.get('model', '')}, "
                         f"MAC `{vc.get('vc_mac', '')}`")
        if vcv["unchecked"]:
            lines.append(f"- _{vcv['unchecked']} of {vcv['total']} VCs not checked "
                         f"({vcv['disconnected']} disconnected, "
                         f"{vcv['errors']} lookup failed)._")
        lines.append("")

    # ── Reference data ──
    lines.append("## Reference data")
    lines.append("")
    lines.append(f"- Discovery time: {r.get('discovery_elapsed', 0):.1f}s")
    if dr:
        lines.append(f"- Drift: {dr.get('switches_with_drift', 0)}/"
                     f"{dr.get('total_switches', 0)} switches with CLI commits, "
                     f"{dr.get('total_cli_commits', 0)} CLI commits, "
                     f"{dr.get('total_netconf_commits', 0)} NETCONF commits")
    if wsl:
        lines.append(f"- Wired SLE: {wsl.get('degraded_cells', 0)}/"
                     f"{wsl.get('total_cells', 0)} cells degraded "
                     f"(<{int(SLE_DEGRADED_THRESHOLD * 100)}% threshold)")
    if ma:
        lines.append(f"- Marvis Actions: {ma.get('count', 0)} wired actions")
    lines.append("")
    lines.append("---")
    lines.append(f"_Generated by health_watchdog.py from a read-only Mist API token. "
                 f"All recommendations require operator review — see the "
                 f"**Talking points** tab for conversation prompts before "
                 f"making any configuration change._")

    return "\n".join(lines)


def build_handoff_package(results, out_dir, threshold=HANDOFF_SCORE_THRESHOLD):
    """Generate per-org handoff markdown files for orgs scoring below threshold.

    Also writes an `index.md` listing every package file with one-line
    summaries — operators forwarding individual files to account teams.

    Returns a list of generated file paths (excluding the index).

    Healthy orgs (composite >= threshold) are silently skipped — they don't
    need handoff packages. The index notes how many were skipped.
    """
    os.makedirs(out_dir, exist_ok=True)

    # Sort attention-needed orgs worst-first
    attention = sorted(
        [r for r in results if r.get("composite_score", 100) < threshold],
        key=lambda x: x.get("composite_score", 100),
    )
    healthy_count = len(results) - len(attention)

    generated = []
    for r in attention:
        slug = _slugify_org(r.get("org_name", ""), r.get("org_id", ""))
        path = os.path.join(out_dir, f"{slug}.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write(_build_handoff_markdown(r))
        generated.append(path)

    # Write the index
    index_path = os.path.join(out_dir, "index.md")
    with open(index_path, "w", encoding="utf-8") as f:
        f.write(f"# Customer Health Handoff Index\n\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n")
        f.write(f"- {len(attention)} orgs scoring below {threshold} "
                f"(handoff packages below)\n")
        f.write(f"- {healthy_count} healthy orgs (no package generated)\n\n")
        if not attention:
            f.write("_No orgs need attention. All scored above the threshold._\n")
            return generated
        f.write("## Attention-needed orgs (worst first)\n\n")
        f.write("| Score | Org | Trend | Top Issue | Package |\n")
        f.write("|---|---|---|---|---|\n")
        for r in attention:
            score = r.get("composite_score", 0)
            org_name = r.get("org_name", "(unnamed)")
            trend = r.get("score_trend")
            trend_str = ("↑" if trend and trend > 0
                         else "↓" if trend and trend < 0
                         else "—")
            # One-line top issue
            scores = r.get("scores", {})
            worst_signal = min(scores.items(), key=lambda kv: kv[1]) if scores else ("?", 0)
            top_issue = f"{worst_signal[0]} at {worst_signal[1]:.0f}"
            slug = _slugify_org(r.get("org_name", ""), r.get("org_id", ""))
            f.write(f"| {score} | {org_name} | {trend_str} | "
                    f"{top_issue} | [{slug}.md]({slug}.md) |\n")
        f.write("\n---\n_Generated by health_watchdog.py_\n")

    return generated


# ── Main ─────────────────────────────────────────────────────────────────────

def _render_only(save_files, output_path, min_switches=0):
    """
    Render-only mode: read one or more saved JSON files (each containing a
    full watchdog results envelope), merge them into a single results list,
    and produce one combined HTML dashboard. No API calls.

    Conflict resolution: if the same org_id appears in multiple files,
    the last-seen wins (later files override earlier files). This matches
    the natural CLI order — pass the freshest file last.

    `min_switches` filters orgs with fewer than that many switches from the
    rendered HTML. The filter is applied AFTER merge so cross-cloud
    aggregation still considers all saved data when deduping. Set to 0 to
    disable filtering (the default).

    Returns 0 on success, exits with a non-zero code on parse/read failures.
    """
    if not save_files:
        print("ERROR: --render needs at least one file argument.")
        sys.exit(1)
    merged_results = []
    merged_ids = {}  # org_id → index in merged_results
    total_api_calls = 0
    clouds_seen = []
    for path in save_files:
        if not os.path.exists(path):
            print(f"ERROR: file not found: {path}")
            sys.exit(1)
        try:
            with open(path) as f:
                envelope = json.load(f)
        except Exception as e:
            print(f"ERROR: could not read {path}: {e}")
            sys.exit(1)
        # Accept either the envelope shape (preferred) or a bare results list
        # (for backwards-compat with hand-edited files).
        if isinstance(envelope, dict) and envelope.get("schema") == "watchdog_results_v1":
            results = envelope.get("results", [])
            total_api_calls += envelope.get("api_calls", 0) or 0
        elif isinstance(envelope, list):
            results = envelope
        else:
            print(f"ERROR: {path} is not a recognized watchdog results file.")
            print(f"       Expected an envelope with schema 'watchdog_results_v1' "
                  f"or a bare results list.")
            sys.exit(1)
        print(f"  Loaded {len(results)} org(s) from {os.path.basename(path)}")
        for r in results:
            oid = r.get("org_id")
            if not oid:
                continue
            cloud = r.get("cloud", "unknown")
            if cloud not in clouds_seen:
                clouds_seen.append(cloud)
            if oid in merged_ids:
                # Override (last file wins). Keeps merged_results stable in size.
                merged_results[merged_ids[oid]] = r
            else:
                merged_ids[oid] = len(merged_results)
                merged_results.append(r)
    print(f"\nMerged {len(merged_results)} unique org(s) across "
          f"{len(clouds_seen)} cloud(s): {', '.join(clouds_seen)}")

    if not merged_results:
        print("ERROR: no orgs to render.")
        sys.exit(1)

    # Apply --min-switches filter at render time. The saved JSON files still
    # contain every org; we just don't render the ones below the threshold.
    # Re-running with a different threshold (or none) is cheap.
    if min_switches > 0:
        before = len(merged_results)
        merged_results = [r for r in merged_results
                          if (r.get("num_switches") or 0) >= min_switches]
        hidden = before - len(merged_results)
        if hidden > 0:
            print(f"Filter: hiding {hidden} org(s) with fewer than "
                  f"{min_switches} switch(es); rendering {len(merged_results)}.")
        if not merged_results:
            print(f"ERROR: --min-switches {min_switches} filtered out every org. "
                  f"Nothing to render.")
            sys.exit(1)

    out_html = output_path or f"health_watchdog_combined_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    print(f"Writing {out_html}...", end="", flush=True)
    build_html_report(merged_results, out_html, total_api_calls)
    print(" done.")
    print(f"\nOpen {out_html} in any browser.")


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="Customer Health Watchdog — 5-signal scoring for Juniper Mist Wired Assurance",
    )
    parser.add_argument(
        "-i", "--internal", action="store_true",
        help=("Use the internal internal events endpoint for events scoring "
              "(per-event role-weighted scoring). Requires VPN access. "
              "Without this flag, uses the public-API hybrid scoring "
              "(works without VPN). Default: off."),
    )
    parser.add_argument(
        "orgs_file", nargs="?", default=None,
        help=("Path to orgs file. Optional — if omitted, looks for "
              "'orgs.json' in the script directory. Accepts either: "
              "(a) JSON: {orgs: [{org_id, cloud, ...}, ...], global_token: '...'}, or "
              "(b) plain text: one org_id (UUID) per line — cloud defaults to global01, "
              "token taken from MIST_TOKEN env var."),
    )
    # Single-org spot-check mode — for judges or someone curious about one org.
    # Bypasses the orgs file entirely; takes the UUID + optional cloud directly.
    # MIST_TOKEN must still be set in the environment.
    parser.add_argument(
        "--org-id", "--org_id", dest="org_id", default=None,
        help=("Score a single org by UUID. Bypasses the orgs file. "
              "Uses MIST_TOKEN env var. Pair with --cloud to override the "
              "default global01."),
    )
    parser.add_argument(
        "--cloud", default=None,
        help=("Cloud to query. Used with --org-id (overrides default) and "
              "with plain-text orgs files (applied to every org). Accepts "
              "canonical names (global01, gc1, ac2, gc2, gc4, eu01, uk, "
              "uae, apac01, apac02, apac03), aliases (eu, gc3, ac6, ac5, "
              "gc5, gc7), or a full base URL. Default: global01 if not set."),
    )
    # Collection-then-render workflow for multi-cloud aggregation.
    # --save writes the full results list as JSON; --render reads one or more
    # such files and produces ONE combined HTML report. The two modes are
    # mutually exclusive — --save runs collection only, --render does no
    # collection at all.
    parser.add_argument(
        "--save", default=None, metavar="OUT.json",
        help=("Save the full results JSON to OUT.json AFTER collection, "
              "skipping HTML render. Use to collect each cloud separately "
              "before combining with --render."),
    )
    parser.add_argument(
        "--render", nargs="+", default=None, metavar="FILE",
        help=("Render-only mode: read one or more saved JSON files (see --save) "
              "and produce a single combined HTML dashboard. No API calls. "
              "Multiple files are concatenated; orgs are de-duplicated by "
              "org_id (last-seen wins). Use this to merge per-cloud "
              "collections into a single portfolio view."),
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help=("Output HTML filename. Defaults to "
              "health_watchdog_<timestamp>.html in the current directory."),
    )
    parser.add_argument(
        # Render-time filter: hide orgs below this switch count threshold.
        # Useful for excluding tiny test/staging orgs from a portfolio view
        # without dropping them from the underlying saved JSON. Operates on
        # `num_switches` (the count from inventory, which is authoritative).
        # Default 0 means no filter applied.
        "--min-switches", type=int, default=0, metavar="N",
        help=("Hide orgs with fewer than N switches from the rendered HTML. "
              "Filter is applied at render time only — saved JSON files always "
              "contain all orgs, so the threshold can be changed by re-rendering. "
              "Default: 0 (no filter)."),
    )
    args = parser.parse_args()
    use_internal_events = bool(args.internal)

    # ── Render-only mode (no collection) ────────────────────────────
    # Short-circuits everything below. Reads JSON files, merges, renders.
    if args.render:
        return _render_only(args.render, args.output, min_switches=args.min_switches)

    print()
    print("+" + "=" * 62 + "+")
    print("|  Customer Health Watchdog                                    |")
    print("|  5-Signal Scoring for Juniper Mist Wired Assurance          |")
    print("+" + "=" * 62 + "+")
    if use_internal_events:
        print("|  Events scoring: INTERNAL (per-event role-weighted)         |")
        print("+" + "=" * 62 + "+")
    print()

    # Note: when --internal is set, we DNS-preflight the per-cloud internal
    # hostnames AFTER orgs are loaded, since we don't know which clouds the
    # run touches until then. See the preflight block further down.

    org_entries = []  # list of {"org_id": ..., "cloud": ..., "name": ..., "token": ...}
    token = ""        # global fallback token; may stay empty if every org carries its own

    # ── Single-org mode (--org-id) ───────────────────────────────────
    # Skip the orgs-file lookup entirely; build a one-entry list from CLI.
    # Token comes from MIST_TOKEN env var. Cloud defaults to global01 unless
    # --cloud is given (accepts short names like 'eu' or full base URLs).
    if args.org_id:
        cloud_to_use = args.cloud or "global01"
        try:
            cloud_url = resolve_cloud(cloud_to_use)
        except ValueError as e:
            print(f"ERROR: invalid cloud '{cloud_to_use}': {e}")
            sys.exit(1)
        env_token = os.environ.get("MIST_TOKEN", "").strip()
        if not env_token:
            print("ERROR: --org-id mode requires MIST_TOKEN env var to be set.")
            sys.exit(1)
        org_entries = [{
            "org_id": args.org_id.strip(),
            "cloud": cloud_url,
            "name": args.org_id.strip()[:8],  # filled in later from API
            "token": env_token,
            "_token_source": "env",
        }]
        token = env_token
        auto_loaded = True
        print(f"Single-org mode: {args.org_id[:8]} → {cloud_url}\n")
    else:
        auto_loaded = False

    # Auto-load orgs.json from the script directory if present.
    # Matches drift_detector.py's convention so the same file drives both tools.
    # If a positional path was given on the CLI, use it; otherwise fall back to
    # orgs.json next to the script. Skip entirely in --org-id mode (already
    # populated above).
    if not auto_loaded:
        if args.orgs_file:
            orgs_path = os.path.abspath(args.orgs_file)
            if not os.path.exists(orgs_path):
                print(f"ERROR: orgs file not found: {orgs_path}")
                sys.exit(1)
        else:
            orgs_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "orgs.json")
        if os.path.exists(orgs_path):
            try:
                with open(orgs_path) as f:
                    file_text = f.read()
                # Try JSON first; if that fails, fall back to plain-text parser
                # (one org_id per line, default cloud=global01).
                raw_orgs = None
                global_token = os.environ.get("MIST_TOKEN", "")
                try:
                    data = json.loads(file_text)
                    raw_orgs = data.get("orgs", data) if isinstance(data, dict) else data
                    if isinstance(data, dict) and data.get("global_token"):
                        global_token = data["global_token"] or global_token
                except json.JSONDecodeError:
                    # Plain-text mode: one UUID per line. Anything that isn't a
                    # bare UUID-shaped token (32 hex chars + 4 dashes) is skipped
                    # silently, so leading comments/blanks/whitespace don't break.
                    import re as _re
                    uuid_re = _re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
                    ids = []
                    for line in file_text.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        if uuid_re.match(line):
                            ids.append(line)
                    if not ids:
                        raise ValueError("no valid org_ids found in file (expected JSON or one UUID per line)")
                    raw_orgs = [{"org_id": i} for i in ids]
                    # `--cloud` from the CLI applies to every org in plain-text
                    # mode — that's the whole point of plain-text format: a
                    # file is a bag of UUIDs, the cloud is chosen at run time.
                    # If --cloud isn't set, default to global01.
                    pt_cloud = args.cloud if args.cloud else "global01"
                    for o in raw_orgs:
                        o["cloud"] = pt_cloud
                    print(f"  [plain-text mode] parsed {len(ids)} org_id(s); cloud={pt_cloud}")

                cli_overrides_json = False
                for o in raw_orgs:
                    # CLI --cloud overrides per-org cloud field. This is the
                    # workflow for "I have a list of org_ids, they all live
                    # on cloud X". Useful for both plain-text mode (the
                    # natural fit) and JSON mode (e.g. you want to re-run
                    # the same list against a different cloud as a one-off).
                    if args.cloud:
                        if o.get("cloud") and o.get("cloud") != args.cloud:
                            cli_overrides_json = True
                        o["cloud"] = args.cloud
                    try:
                        # Default cloud to global01 if neither file nor CLI specified
                        cloud_url = resolve_cloud(o.get("cloud", "global01"))
                    except ValueError as e:
                        print(f"  [skip] org {o.get('org_id', '?')[:8]}: {e}")
                        continue
                    per_org_token = o.get("token", "")
                    org_entries.append({
                        "org_id": o["org_id"],
                        "cloud": cloud_url,
                        "name": o.get("name", o["org_id"][:8]),
                        "token": per_org_token or global_token,
                        "_token_source": "org" if per_org_token else "global",
                    })
                if org_entries:
                    token = global_token  # fallback for any per-org entries without a token
                    auto_loaded = True
                    print(f"Auto-loaded {len(org_entries)} org(s) from {orgs_path}")
                    if cli_overrides_json:
                        print(f"  NOTE: --cloud {args.cloud} overrode per-org cloud values from the JSON file")
                    # Print per-org line only when count is small; otherwise summarize
                    if len(org_entries) <= 30:
                        for o in org_entries:
                            print(f"  {o['name']} → {o['cloud']} ({o['_token_source']} token)")
                    else:
                        sample = org_entries[:3]
                        for o in sample:
                            print(f"  {o['name']} → {o['cloud']} ({o['_token_source']} token)")
                        print(f"  ... and {len(org_entries) - 3} more")
                    # Safety check: any entry without ANY token can't proceed
                    missing = [o for o in org_entries if not o["token"]]
                    if missing:
                        print(f"\nError: {len(missing)} org(s) have no token and no "
                              f"global_token fallback set in orgs.json or MIST_TOKEN env var.")
                        sys.exit(1)
            except Exception as e:
                print(f"Warning: could not auto-load {orgs_path}: {e}")
                print("Falling through to interactive mode.")

    if not auto_loaded:
        token = getpass.getpass("Mist API token (input hidden): ").strip()
        if not token:
            print("Error: token required.")
            sys.exit(1)

        # Input mode: file or interactive
        print("\nInput mode:")
        print("  1. Enter org IDs interactively (single cloud)")
        print("  2. Load from JSON file (per-org cloud routing)")
        mode = input("Mode [1]: ").strip() or "1"

        if mode == "2":
            fpath = input("JSON file path: ").strip()
            if not os.path.exists(fpath):
                print(f"Error: file not found: {fpath}")
                sys.exit(1)
            with open(fpath) as f:
                data = json.load(f)
            orgs = data.get("orgs", data) if isinstance(data, dict) else data
            for o in orgs:
                try:
                    cloud_url = resolve_cloud(o.get("cloud", "https://api.mist.com"))
                except ValueError as e:
                    print(f"  [skip] org {o.get('org_id', '?')[:8]}: {e}")
                    continue
                org_entries.append({
                    "org_id": o["org_id"],
                    "cloud": cloud_url,
                    "name": o.get("name", o["org_id"][:8]),
                    "token": o.get("token", ""),
                })
            print(f"  Loaded {len(org_entries)} orgs from {fpath}")
            for o in org_entries:
                tok_src = "org token" if o["token"] else "global token"
                print(f"    {o['name']} → {o['cloud']} ({tok_src})")
        else:
            print("\nSelect Mist cloud:")
            for k, v in sorted(CLOUD_URLS.items(), key=lambda x: int(x[0])):
                label = v.replace("https://", "")
                print(f"  {k:>2}. {label}")
            cloud = input("Cloud [1]: ").strip() or "1"
            base_url = CLOUD_URLS.get(cloud, CLOUD_URLS["1"])
            print(f"  Using {base_url}")

            print("\nEnter org_ids (one per line, blank line to finish):")
            while True:
                line = input("  org_id: ").strip()
                if not line:
                    break
                org_entries.append({
                    "org_id": line,
                    "cloud": base_url,
                    "name": line[:8],
                })

    if not org_entries:
        print("Error: at least one org_id required.")
        sys.exit(1)

    # Load previous run data
    previous_data = load_previous_data()

    # Cloud-aware internal-endpoint preflight (deferred from earlier).
    # We test the SPECIFIC hostnames this run will use — both the events
    # host and the VC host for each cloud in org_entries. The single
    # hardcoded test in the earlier version assumed every run hit global01.
    if use_internal_events:
        unique_clouds = {e["cloud"] for e in org_entries}
        hosts_to_test = _internal_hosts_for_clouds(unique_clouds)
        if not hosts_to_test:
            # No org pointed at a cloud we know about — preflight can't help.
            # Skip silently; per-fetch errors will surface later if anything's wrong.
            print(f"Internal mode: no recognized clouds in this run, skipping preflight.\n")
        else:
            unreachable = []
            for host in sorted(hosts_to_test):
                if not _internal_endpoint_reachable(host):
                    unreachable.append(host)
            if unreachable:
                print("ERROR: --internal flag set but the following internal")
                print("       endpoint(s) are NOT reachable:")
                for host in unreachable:
                    print(f"         {host}")
                print("       This endpoint requires connection to the corporate VPN.")
                print("       Either connect to the VPN and retry, or run without -i")
                print("       to use the public-API hybrid scoring path.")
                sys.exit(1)
            cloud_label = ", ".join(sorted(
                cloud_short_name(c) for c in unique_clouds
            )) or "unknown"
            print(f"Internal endpoints reachable for {len(hosts_to_test)} host(s) "
                  f"across cloud(s): {cloud_label}.")
            print(f"Throttling: {INTERNAL_INTER_PAGE_DELAY_MS}ms between pages.\n")

    # ── Phase 1: Discovery ──
    print(f"\n{'=' * 62}")
    print("PHASE 1: Discovery — fetching data for each org")
    print(f"{'=' * 62}\n")

    discovery = []
    skipped_orgs = []

    for entry in org_entries:
        org_id = entry["org_id"]
        base_url = entry["cloud"]
        # Per-org token: use org-specific token if provided, else fall back to global
        org_token = entry.get("token", token)
        session = requests.Session()
        session.headers.update({
            "Authorization": f"Token {org_token}",
            "Content-Type": "application/json",
        })
        # Track per-org wall time. Used to surface API-call cost in the report
        # and especially for comparing the three event-scoring methods (method
        # C is significantly slower; the timer makes that visible).
        org_start_time = time.time()
        # Reset per-org API-call attribution. Each phase below pushes its
        # name onto the rate-limiter's phase stack so we can print a
        # breakdown at end-of-org showing which fetcher cost what.
        rate.reset_phase_counts()
        try:
            rate.enter_phase("org_name")
            org_name = get_org_name(session, base_url, org_id)
            rate.exit_phase()
            entry["name"] = org_name  # update with real name
            print(f"  {org_name} ({org_id[:8]}...) → {base_url}")

            # Org stats
            print(f"    Org stats...", end="", flush=True)
            rate.enter_phase("org_stats")
            org_stats = get_org_stats(session, base_url, org_id)
            rate.exit_phase()
            num_devices = org_stats.get("num_devices", 0)
            num_sites = org_stats.get("num_sites", 0)
            # AP and switch counts from org_stats. Used in sidebar to give
            # operators a breakdown rather than just the lumped device total.
            # num_switches gets overwritten later with len(switches) from the
            # inventory call, which is more accurate (org_stats counts can lag
            # by minutes during onboarding/decom). num_aps stays from org_stats
            # since we don't fetch APs directly.
            num_aps = org_stats.get("num_aps", 0) or 0
            num_switches = org_stats.get("num_switches", 0) or 0
            print(f" {num_devices} devices ({num_switches} sw, {num_aps} ap), {num_sites} sites")

            # Sites — fetch the id-to-name mapping so the dashboard can
            # display human-readable site names instead of UUIDs. One
            # API call per org (paginated only for orgs > 1000 sites,
            # rare). Empty dict on failure — dashboard falls back to
            # short site_id, no functional impact.
            print(f"    Sites...", end="", flush=True)
            site_names = {}
            try:
                rate.enter_phase("sites")
                site_names = get_sites(session, base_url, org_id)
                rate.exit_phase()
                print(f" {len(site_names)} sites named")
            except Exception as e:
                rate.exit_phase()
                print(f" failed ({type(e).__name__}) — falling back to site IDs")
                site_names = {}

            # Device connection status — exact switch/AP connected and
            # disconnected counts for reports. 6 cheap calls.
            print(f"    Device status...", end="", flush=True)
            try:
                rate.enter_phase("device_status")
                device_status = get_device_status_counts(session, base_url, org_id)
                rate.exit_phase()
                sw_ = device_status.get("switch") or {}
                ap_ = device_status.get("ap") or {}
                fmt = (lambda x: "?" if x.get("connected") is None else
                       f"{x['connected']}/{x.get('deployed')} connected"
                       + (f", {x['unassigned']} unassigned" if x.get("unassigned") else ""))
                print(f" switches {fmt(sw_)}; APs {fmt(ap_)}")
            except Exception as e:
                rate.exit_phase()
                device_status = {}
                print(f" failed ({type(e).__name__})")

            # Wired SLE (per-site, last 7d)
            print(f"    Wired SLE...", end="", flush=True)
            wired_sle_analysis = None
            try:
                rate.enter_phase("wired_sle")
                wired_sle_data = get_wired_sle(session, base_url, org_id)
                rate.exit_phase()
                wired_sle_analysis = analyze_wired_sle(wired_sle_data)
                if wired_sle_analysis:
                    deg_count = len(wired_sle_analysis.get("degraded_pairs") or [])
                    print(f" {wired_sle_analysis['score_pct']:.1f}% "
                          f"({wired_sle_analysis['sites_with_data']}/{wired_sle_analysis['total_sites']} sites)"
                          + (f" — {deg_count} degraded site/metric pair(s)" if deg_count else ""))
                    # Drill down on degraded pairs to surface root-cause classifiers
                    if deg_count:
                        print(f"      Drilling down on {min(deg_count, 30)} pair(s)...",
                              end="", flush=True)
                        rate.enter_phase("sle_drilldown")
                        wired_sle_analysis["site_findings"] = enrich_with_site_drilldown(
                            session, base_url, wired_sle_analysis
                        )
                        rate.exit_phase()
                        # Top finding for at-a-glance log line
                        sf = wired_sle_analysis["site_findings"]
                        if sf:
                            top = sf[0]
                            print(f" worst: {top.get('metric')}@{top['site_id'][:8]} "
                                  f"value={top.get('site_value', 0):.2f}, "
                                  f"top classifier={top.get('top_classifier') or 'none'}")
                        else:
                            print(" (drill-down returned no findings)")
                else:
                    # Show why no data was returned — concise version
                    raw_sites = (wired_sle_data.get("results")
                                 or wired_sle_data.get("data")
                                 if isinstance(wired_sle_data, dict) else None)
                    if raw_sites is None:
                        print(" no data (API returned unexpected shape)")
                    elif len(raw_sites) == 0:
                        print(" no data (0 sites in response)")
                    else:
                        sites_with_metrics = [s for s in raw_sites
                                               if any(k.startswith("switch-") for k in s)]
                        if not sites_with_metrics:
                            print(f" no data ({len(raw_sites)} sites, none with SLE metrics)")
                        else:
                            first = sites_with_metrics[0]
                            available = [k for k in first if k.startswith("switch-")]
                            print(f" no data ({len(raw_sites)} sites, "
                                  f"{len(sites_with_metrics)} with metrics, "
                                  f"available metrics: {available})")
            except Exception as e:
                print(f" [failed: {e}]")

            # Config Drift (7-day CLI vs NETCONF commit analysis + SLE correlation)
            # Delegates to drift_detector.analyze_org which runs its own API calls.
            # Reuses this org's base_url + token via a MistClient instance; no
            # shared state with the watchdog's session beyond the token string.
            #
            # sle_correlation_enabled=False: the SLE pre/post correlation produced
            # too many false positives (single-hour pre-windows looked "quiet"
            # by chance, post-windows looked "noisy" by normal-baseline activity,
            # → spurious "drift caused regression" claims). Drift detection
            # itself stays — we still surface CLI commit activity — but the
            # severity is now derived from drift_ratio alone.
            drift_report = None
            if DRIFT_AVAILABLE:
                print(f"    Config drift...", end="", flush=True)
                try:
                    # drift_detector.MistClient expects base_url to include
                    # the /api/v1 path component (it appends paths directly).
                    # The watchdog's CLOUD_NAME_TO_URL intentionally strips
                    # /api/v1 because its own api_get() adds it at call sites.
                    # Bridge the two conventions here.
                    drift_base = base_url.rstrip("/") + "/api/v1"
                    drift_client = DriftMistClient(drift_base, org_token)
                    drift_report = drift_analyze_org(
                        drift_client, org_id, base_url,
                        window_days=7,
                        sle_correlation_enabled=False,
                    )
                    # drift_detector uses its own MistClient (separate session,
                    # bypasses watchdog's rate-limiter). Pull its call counter
                    # so the per-org breakdown attributes drift cost correctly.
                    rate.phase_counts["drift"] = (
                        rate.phase_counts.get("drift", 0)
                        + getattr(drift_client, "api_call_count", 0)
                    )
                    n_drift = drift_report.switches_with_drift
                    n_total = drift_report.total_switches
                    print(f" {n_drift}/{n_total} drifted ({drift_report.severity})")
                except Exception as e:
                    print(f" [failed: {e}]")
            else:
                print(f"    Config drift... [module unavailable, neutral score]")

            # Alarms removed in the 5-signal rewrite — events signal absorbed
            # the intent, and counting alarms double-counted the same underlying
            # incidents.

            # Marvis Actions — grouped by category+symptom; filtered to wired
            # categories (switch + layer_1) in analyze_marvis_actions. Single
            # API call, no detail-fetch needed since cross-domain and
            # self-drivable signals were retired with the old config hygiene
            # signal.
            print(f"    Marvis Actions...", end="", flush=True)
            try:
                rate.enter_phase("marvis")
                marvis_data = get_marvis_actions(session, base_url, org_id)
                rate.exit_phase()
                marvis_analysis = analyze_marvis_actions(marvis_data)
                top_syms = sorted(marvis_analysis["symptoms"].items(),
                                   key=lambda x: x[1], reverse=True)[:3]
                sym_str = ", ".join(f"{s}:{c}" for s, c in top_syms) or "none"
                excl = marvis_analysis.get("excluded_count", 0)
                excl_str = f", {excl} sw_offline excluded" if excl else ""
                print(f" {marvis_analysis['count']} wired{excl_str} (top: {sym_str})")
            except Exception as e:
                print(f" [failed: {e}]")
                marvis_analysis = {"count": 0, "symptoms": {}, "excluded_count": 0}

            # ── Silence signals: tickets + Marvis engagement + webhooks ──────
            # Each is fetched defensively. compute_silence_score handles any
            # combination of success/error; failures degrade to "unknown" for
            # that channel rather than poisoning the silence_score.
            print(f"    Silence signals...", end="", flush=True)
            rate.enter_phase("silence")
            tickets_data    = fetch_org_tickets(session, base_url, org_id)
            marvis_engage   = fetch_marvis_engagement(session, base_url, org_id)
            webhooks_data   = fetch_org_webhooks(session, base_url, org_id)
            rate.exit_phase()
            silence         = compute_silence_score(tickets_data, marvis_engage, webhooks_data)

            # Console summary — surface unknowns explicitly so operator knows
            # if a signal failed for this org.
            tk_str = (f"{tickets_data['total']} tickets/{tickets_data['window_days']}d "
                      f"({tickets_data.get('total_7d', 0)}/7d)"
                      if tickets_data.get("error") is None
                      else f"tickets:err({tickets_data['error'][:30]})")
            wh_str = (f"{webhooks_data['enabled']}/{webhooks_data['total']} webhooks"
                      if webhooks_data.get("error") is None
                      else f"webhooks:err({webhooks_data['error'][:40]})")
            tier_emoji = {"silent": "🔇", "quiet": "", "vocal": "", "unknown": ""}
            print(f" {tier_emoji[silence['tier']]} {silence['tier']} "
                  f"(engagement {1.0 - silence['score']:.2f}) — {tk_str}, {wh_str}")

            # Switch event counts (direct API — single call, distinct by type).
            # AP events dropped; stability signal retired; events signal
            # now consumes the full switch-event count map in score_events.
            print(f"    Event counts (switches)...", end="", flush=True)
            rate.enter_phase("event_count")
            sw_events = get_event_counts(session, base_url, org_id, "switch")
            rate.exit_phase()
            all_events = extract_event_counts(sw_events)
            total_events = sum(all_events.values())
            matched = sum(1 for k in all_events if k in EVENT_SEVERITY)
            print(f" {total_events} events across {len(all_events)} types "
                  f"({matched} scored)")

            # Network templates
            print(f"    Templates...", end="", flush=True)
            rate.enter_phase("templates")
            sites = paginate_sites(session, base_url, org_id)
            rate.exit_phase()
            tpl_counts = defaultdict(int)
            for _, tid in sites:
                if tid:
                    tpl_counts[tid] += 1
            # Get the most-used template
            bp_data = {"bpdu_pct": 100, "storm_pct": 100, "protect_re": False,
                       "protect_re_pct": 0,
                       "vmac_pct": 100, "firmware_pct": 100,
                       "vc_preprov_pct": 100,
                       "vc_preprov_detail": {"vc_total": 0, "vc_preprovisioned": 0,
                                              "vc_runtime_elected": 0,
                                              "vc_check_errors": 0,
                                              "vc_skipped_disconnected": 0,
                                              "preprov_pct": 100,
                                              "non_preprov_vcs": [],
                                              "errored_vcs": []},
                       "avg_score": 80}
            if tpl_counts:
                # Audit.py iterates ALL templates per org and aggregates port-
                # usage counts across them. Watchdog previously analyzed only
                # the most-used template, which produced misleading scores when
                # an org had multiple templates with different posture. Now
                # match audit.py exactly.
                tpl_total_access = 0
                tpl_bpdu_pass = 0
                tpl_storm_pass = 0
                tpl_protect_re_yes = 0
                tpl_protect_re_total = 0
                tpl_summaries = []   # for the console line
                rate.enter_phase("templates")
                # Sort templates by site count desc so the console line shows
                # the most-used one first.
                for tid, cnt in sorted(tpl_counts.items(), key=lambda kv: -kv[1]):
                    try:
                        tpl = get_template_detail(session, base_url, org_id, tid)
                    except Exception as e:
                        print(f"\n      template {tid[:8]} fetch failed: {e}", end="")
                        continue
                    tpl_name = tpl.get("name", tid[:8])
                    port_analysis = analyze_port_usages(tpl.get("port_usages", {}))
                    tpl_total_access += port_analysis["total_access"]
                    tpl_bpdu_pass += port_analysis["bpdu_pass"]
                    tpl_storm_pass += port_analysis["storm_pass"]
                    # Protect-RE: must have enabled=true (not just non-empty dict)
                    pr_dict = tpl.get("switch_mgmt", {}).get("protect_re", {})
                    has_pr = (isinstance(pr_dict, dict)
                              and pr_dict.get("enabled", False))
                    tpl_protect_re_total += 1
                    if has_pr:
                        tpl_protect_re_yes += 1
                    tpl_summaries.append(
                        f"{tpl_name}({cnt} sites, ProtRE:{'Y' if has_pr else 'N'})"
                    )
                bpdu_pct = (round(tpl_bpdu_pass / tpl_total_access * 100)
                            if tpl_total_access else 100)
                storm_pct = (round(tpl_storm_pass / tpl_total_access * 100)
                             if tpl_total_access else 100)
                # Protect-RE as percentage of templates with enabled=true.
                # An org with 3 templates where 2 have it enabled scores 67%.
                protect_re_pct = (round(tpl_protect_re_yes / tpl_protect_re_total * 100)
                                  if tpl_protect_re_total else 100)
                # has_protect_re kept for the existing chip / recommendation
                # boolean checks. True iff ALL templates have it (most strict
                # reading; a missing one is a real gap).
                has_protect_re = (tpl_protect_re_yes == tpl_protect_re_total
                                  and tpl_protect_re_total > 0)
                summary_str = " | ".join(tpl_summaries[:3])
                if len(tpl_summaries) > 3:
                    summary_str += f" + {len(tpl_summaries) - 3} more"
                print(f" {len(tpl_counts)} templates: BPDU:{bpdu_pct}% "
                      f"Storm:{storm_pct}% ProtRE:{protect_re_pct}% ({summary_str})")
                rate.exit_phase()
            else:
                bpdu_pct = 100
                storm_pct = 100
                protect_re_pct = 100
                has_protect_re = False
                print(" no templates")

            # Switch inventory (firmware classification)
            print(f"    Inventory...", end="", flush=True)
            rate.enter_phase("inventory")
            switches = get_all_switches(session, base_url, org_id)
            rate.exit_phase()
            # Authoritative switch count from the inventory call. Overwrites
            # the org_stats number which can lag by minutes during onboarding.
            num_switches = len(switches)
            fw_cur, fw_out, fw_nsx, fw_unk = 0, 0, 0, 0
            for sw in switches:
                cls = classify_firmware(sw["version"])
                if cls == "current": fw_cur += 1
                elif cls == "outdated": fw_out += 1
                elif cls == "non-sx": fw_nsx += 1
                else: fw_unk += 1
            fw_classifiable = fw_cur + fw_out + fw_nsx
            firmware_pct = round(fw_cur / fw_classifiable * 100) if fw_classifiable else 100

            # VC analysis: separate inventory call with master=true&vc_mac=true
            # to match audit.py's denominator exactly. The /inventory/search
            # filter does the heavy lifting server-side.
            rate.enter_phase("vc_preprov")
            vc_masters = get_vc_masters(session, base_url, org_id)
            vc_total = len(vc_masters)
            rate.exit_phase()

            # The actual per-VC fetch — by far the most expensive part of the
            # run for orgs with many VCs (~1 API call per connected VC). In
            # -i mode, redirect to the internal kafka endpoint which returns
            # the same preprovisioned bit without counting against the public
            # 5000/hr rate limit. Without -i, fall back to per-VC /vc calls.
            vc_preprov_start = time.time()
            if use_internal_events:
                vc_preprov, vc_internal_calls = analyze_vc_preprovisioning_internal(
                    vc_masters, base_url=base_url
                )
                # Internal-endpoint calls bypass rate.record(), so push the
                # count directly into phase_counts for the per-org breakdown.
                rate.phase_counts["vc_preprov_internal"] = (
                    rate.phase_counts.get("vc_preprov_internal", 0)
                    + vc_internal_calls
                )
            else:
                rate.enter_phase("vc_preprov")
                vc_preprov = analyze_vc_preprovisioning(session, base_url, vc_masters)
                rate.exit_phase()
            vc_preprov_pct = vc_preprov["preprov_pct"]
            vc_preprov_elapsed = time.time() - vc_preprov_start

            # vMAC % uses the same determinable subset as preprov %, matching
            # audit.py's g_vmac_pct = g_vmac / g_vc_total where g_vc_total is
            # vc_pre + vc_not (excludes errored). Apples-to-apples with preprov.
            determinable_vcs = (vc_preprov["vc_preprovisioned"]
                                + vc_preprov["vc_runtime_elected"])
            vc_vmac = sum(1 for v in vc_masters
                           if v.get("vc_mac", "").startswith("0200"))
            # But only count vMAC for VCs that were determinable for preprov
            # (the connected ones whose /vc call succeeded). Otherwise the
            # numerator could exceed the denominator.
            checkable_macs = {v["vc_mac"] for v in vc_masters
                               if v.get("status") == "connected"
                               and v.get("vc_mac")}
            errored_macs = {ev["vc_mac"] for ev in vc_preprov.get("errored_vcs", [])
                             if ev.get("vc_mac")}
            determinable_macs = checkable_macs - errored_macs
            vc_vmac_determinable = sum(
                1 for v in vc_masters
                if v.get("vc_mac", "").startswith("0200")
                and v.get("vc_mac") in determinable_macs
            )
            vmac_pct = (round(vc_vmac_determinable / determinable_vcs * 100)
                        if determinable_vcs else 100)

            err_count = vc_preprov.get("vc_check_errors", 0)
            skipped_count = vc_preprov.get("vc_skipped_disconnected", 0)
            extras = []
            if skipped_count:
                extras.append(f"{skipped_count} disconnected skipped")
            if err_count:
                extras.append(f"{err_count} check error(s)")
            extras_str = (", " + ", ".join(extras)) if extras else ""
            vc_str = (f"{vc_total} VCs, vMAC:{vmac_pct}% ({vc_vmac_determinable}/{determinable_vcs}), "
                      f"preprov:{vc_preprov_pct}% ({vc_preprov['vc_preprovisioned']}/"
                      f"{determinable_vcs} determinable, "
                      f"{vc_preprov_elapsed:.1f}s{extras_str})"
                      if vc_total else "no VCs")
            print(f" {len(switches)} switches, FW:{firmware_pct}% current, {vc_str}")
            # Surface the first few VC check errors with their reasons so
            # operators can debug — previously these were silently dropped.
            errored_vcs = vc_preprov.get("errored_vcs") or []
            if errored_vcs:
                # Group by error reason for a compact summary
                reason_counts = defaultdict(int)
                for ev in errored_vcs:
                    reason_counts[ev.get("error", "unknown")] += 1
                for reason, count in sorted(reason_counts.items(),
                                              key=lambda kv: -kv[1]):
                    print(f"      VC check errors ({count}): {reason}")
                # Show the first 3 specific VCs so the operator can investigate
                for ev in errored_vcs[:3]:
                    print(f"        - {ev.get('name') or '(unnamed)'} "
                          f"vc_mac={ev.get('vc_mac', '')} "
                          f"site_id={(ev.get('site_id') or '')[:8]}... "
                          f"({ev.get('error', '')})")
                if len(errored_vcs) > 3:
                    print(f"        - ... and {len(errored_vcs) - 3} more")

            # Events scoring: branch on -i flag.
            # Without -i: hybrid path (State A). /count pre-screen partitions
            #   into low-vol (paginated /search) + high-vol (flat penalty).
            # With -i:    internal-endpoint path. ALL events fetched and
            #   role-weighted per-event. No high-vol penalty layer.
            #
            # If the internal fetch fails for this org, log and continue —
            # other orgs in the run aren't affected. The per-org events
            # signal becomes neutral (75) for the failed org rather than
            # killing the whole run.
            low_volume_data = None
            internal_events_data = None
            if use_internal_events:
                ie_start = time.time()
                print(f"    Internal events fetch...", end="", flush=True)
                try:
                    internal_events_data = fetch_all_events_role_weighted(org_id, base_url=base_url)
                    ie_elapsed = internal_events_data.get("elapsed_seconds",
                                                          time.time() - ie_start)
                    trunc_str = " [TRUNCATED]" if internal_events_data.get("truncated") else ""
                    flap_skipped = internal_events_data.get("port_flap_skipped", 0) or 0
                    flap_str = f", {flap_skipped:,} port-flap dups skipped" if flap_skipped else ""
                    print(f" {internal_events_data['total_events']:,} events, "
                          f"{internal_events_data['core_dist_events']:,} on core/dist, "
                          f"{internal_events_data['pages_fetched']} pages, "
                          f"{ie_elapsed:.1f}s{flap_str}{trunc_str}")
                    # Internal endpoint uses its own session, bypasses watchdog
                    # rate-limiter. Attribute its pages-fetched as the call count
                    # for the internal_events phase so the per-org breakdown
                    # reflects actual API cost.
                    rate.phase_counts["internal_events"] = (
                        rate.phase_counts.get("internal_events", 0)
                        + internal_events_data.get("pages_fetched", 0)
                    )
                except Exception as e:
                    ie_elapsed = time.time() - ie_start
                    print(f" [FAILED after {ie_elapsed:.1f}s: {str(e)[:120]}]")
                    print(f"    [continuing with neutral events score for this org]")
                    internal_events_data = None
            else:
                # State A hybrid path: /count → partition → fetch low-vol via /search
                low_vol_types = [
                    t for t, c in all_events.items()
                    if c < HIGH_VOLUME_THRESHOLD
                    and EVENT_SEVERITY.get(t) is not None  # only scored types
                ]
                high_vol_types = [
                    t for t, c in all_events.items()
                    if c >= HIGH_VOLUME_THRESHOLD
                    and EVENT_SEVERITY.get(t) is not None
                ]
                print(f"    Event partition: {len(low_vol_types)} low-vol "
                      f"(searching), {len(high_vol_types)} high-vol "
                      f"(flat penalty)")

                if low_vol_types:
                    lv_start = time.time()
                    print(f"    Low-vol search...", end="", flush=True)
                    try:
                        rate.enter_phase("events_search")
                        low_volume_data = fetch_low_volume_events(
                            session, base_url, org_id, low_vol_types
                        )
                        rate.exit_phase()
                        lv_elapsed = time.time() - lv_start
                        trunc_str = " [TRUNCATED]" if low_volume_data.get("truncated") else ""
                        print(f" {low_volume_data['total_events']:,} events, "
                              f"{low_volume_data['core_dist_events']:,} on core/dist, "
                              f"{low_volume_data['pages_fetched']} pages, "
                              f"{lv_elapsed:.1f}s{trunc_str}")
                    except Exception as e:
                        lv_elapsed = time.time() - lv_start
                        print(f" [failed after {lv_elapsed:.1f}s: {e}]")

            bp_data = {
                "bpdu_pct": bpdu_pct, "storm_pct": storm_pct,
                "protect_re": has_protect_re,           # bool — back-compat
                "protect_re_pct": protect_re_pct,       # NEW — % of templates
                "vmac_pct": vmac_pct,
                "firmware_pct": firmware_pct,
                "vc_preprov_pct": vc_preprov_pct,
                "vc_preprov_detail": vc_preprov,
                "avg_score": score_best_practice(bpdu_pct, storm_pct,
                                                  protect_re_pct, vmac_pct,
                                                  firmware_pct, vc_preprov_pct),
            }

            discovery.append({
                "org_id": org_id, "org_name": org_name,
                # Cloud short-name (e.g. "global01") for the dashboard column
                # and filter pills. Reverse-resolved from base_url so multi-cloud
                # runs label each org with its home cloud.
                "cloud": cloud_short_name(base_url),
                "org_stats": org_stats,
                "site_names": site_names,
                "device_status": device_status,
                "wired_sle": wired_sle_analysis,
                "drift_report": drift_report,
                "num_devices": num_devices, "num_sites": num_sites,
                "num_aps": num_aps, "num_switches": num_switches,
                "marvis_analysis": marvis_analysis,
                "event_counts": all_events,
                "best_practice": bp_data,
                "switches": switches,
                "low_volume_data": low_volume_data,
                "internal_events_data": internal_events_data,
                "_internal_attempted": use_internal_events,
                # Silence signals — must be stored here, not left as locals,
                # because Phase 3's `for d in discovery` loop reads from this
                # dict. Without these fields, the result dict would inherit
                # whatever local values lingered from the LAST processed org
                # in Phase 1, leaking that org's data into all 250 results.
                "tickets":           tickets_data,
                "marvis_engagement": marvis_engage,
                "webhooks":          webhooks_data,
                "silence":           silence,
                "discovery_elapsed": time.time() - org_start_time,
            })
            # Per-org API-call breakdown — surfaces which fetcher costs what.
            # Phases printed in stable execution order so eye scans match the
            # console log above. Includes 0-count phases only if explicitly
            # entered (e.g. drift attempted but no calls = absent here).
            pc = rate.phase_counts
            # Phases that bypass the public 5000/hr rate limiter via the
            # internal endpoints (different host, no auth, internal network).
            # NOTE: drift uses the public Mist API too (separate session, but
            # same token/host/quota) — its calls still count against 5000/hr.
            INTERNAL_PHASES = {"internal_events", "vc_preprov_internal"}
            public_total = sum(c for p, c in pc.items() if p not in INTERNAL_PHASES)
            internal_total = sum(c for p, c in pc.items() if p in INTERNAL_PHASES)
            phase_order = [
                "org_name", "org_stats", "wired_sle", "sle_drilldown",
                "drift", "marvis", "silence", "event_count",
                "templates", "inventory", "vc_preprov", "vc_preprov_internal",
                "events_search", "internal_events",
            ]
            parts = [f"{p}:{pc[p]}" for p in phase_order if p in pc and pc[p] > 0]
            extra = [f"{p}:{c}" for p, c in pc.items()
                     if p not in phase_order and c > 0]
            print(f"    [API calls: public={public_total} internal={internal_total}  "
                  + " ".join(parts + extra) + "]")
            print(f"    [discovery total: {time.time() - org_start_time:.1f}s]")

        except requests.exceptions.HTTPError as e:
            code = e.response.status_code if e.response is not None else "?"
            elapsed = time.time() - org_start_time
            print(f"\n  ** SKIPPED org {org_id[:8]} after {elapsed:.1f}s: HTTP {code} **")
            skipped_orgs.append((org_id, code))
        except Exception as e:
            elapsed = time.time() - org_start_time
            print(f"\n  ** SKIPPED org {org_id[:8]} after {elapsed:.1f}s: {e} **")
            skipped_orgs.append((org_id, str(e)))

    if skipped_orgs:
        print(f"\n  {len(skipped_orgs)} org(s) skipped due to errors.")

    if not discovery:
        print("No orgs to score. Exiting.")
        sys.exit(1)

    # ── Phase 2: Estimate ──
    print(f"\n{'=' * 62}")
    print("PHASE 2: API call summary")
    print(f"{'=' * 62}")
    print(f"  Total API calls used: {rate.total_calls}")
    print(f"  Orgs processed:       {len(discovery)}")
    print(f"  Mist API hourly limit: {API_LIMIT_PER_HOUR}")
    pct = round(rate.total_calls / API_LIMIT_PER_HOUR * 100)
    print(f"  Usage: {pct}% of hourly limit")

    # ── Phase 3: Score ──
    print(f"\n{'=' * 62}")
    print("PHASE 3: Scoring all orgs")
    print(f"{'=' * 62}\n")

    results = []
    current_run_data = {}

    for d in discovery:
        org_id = d["org_id"]
        org_name = d["org_name"]
        num_sites = d["num_sites"]
        num_devices = d["num_devices"]
        num_aps = d.get("num_aps", 0)
        num_switches = d.get("num_switches", 0)
        ev = d["event_counts"]
        ma = d["marvis_analysis"]
        bp = d["best_practice"]
        wired_sle = d.get("wired_sle")
        drift_report = d.get("drift_report")

        # Compute 5 signal scores
        sle_s = score_sle(wired_sle)                     # signal 1 (wired-only)
        # Events signal: branch on whether internal-endpoint data is available.
        #   - With internal data: score_events_internal (per-event role
        #     weighting, no high-vol penalty)
        #   - Otherwise: hybrid score_events (State A — high-vol penalty
        #     plus low-vol /search role weighting)
        # If internal-mode was requested but THIS org failed (data is None),
        # fall back to neutral 75 rather than running hybrid path with
        # potentially-stale State A inputs.
        internal_data = d.get("internal_events_data")
        if internal_data:
            # Sum sev3 events from the public /count response (fetched in
            # Phase 1). Sev 3 is intentionally NOT fetched from the
            # internal endpoint to avoid paginating large volumes; the
            # scoring uses a flat penalty if total > threshold.
            sev3_count = sum(
                cnt for etype, cnt in (ev or {}).items()
                if EVENT_SEVERITY.get(etype) == 3
            )
            events_result = score_events_internal(internal_data, num_sites,
                                                   sev3_total_count=sev3_count)
        elif d.get("_internal_attempted"):
            # Internal was requested but failed for this org. Surface the
            # neutral score honestly.
            events_result = {
                "score": 75, "score_pre_penalty": 75, "high_vol_penalty": 0,
                "high_vol_event_types": [], "low_vol_score_detail": {},
                "low_vol_role_weighted": False,
                "low_vol_meta": {"pages_fetched": 0, "core_dist_events": 0,
                                  "total_events": 0, "truncated": False},
                "raw_points_log": 0, "raw_points_linear": 0,
                "ppsd_log": 0, "ppsd_linear": 0,
                "top_events": [], "events_matched": 0, "events_unmatched": 0,
                "active_mode": EVENT_SCORE_MODE,
                "scoring_path": "internal_per_event_failed",
            }
        else:
            events_result = score_events(
                ev, num_sites,
                low_volume_data=d.get("low_volume_data"),
            )
        events_s = events_result["score"]
        marvis_s = score_marvis(ma["count"], num_sites)  # signal 3 (wired-filtered)
        bp_s = bp["avg_score"]                           # signal 4
        drift_s = score_drift(drift_report)              # signal 5

        scores = {
            "sle":           sle_s,
            "events":        events_s,
            "marvis":        marvis_s,
            "best_practice": bp_s,
            "drift":         drift_s,
        }

        composite = compute_composite(scores)
        bkt = bucket_label(composite)

        # Delta tracking. Previous-run data can be in either of two shapes:
        #   (a) legacy:  {org_id: {event_type: count}}              — pre-triage-view
        #   (b) current: {org_id: {"events": {...}, "composite": X,
        #                          "ts": epoch}}                    — shipped with
        #                exec-triage view so we can render score trend
        # Detect which shape `prev_org` is in so old state files don't break.
        prev_org = previous_data.get(org_id, {}) or {}
        if "events" in prev_org and isinstance(prev_org["events"], dict):
            prev_events = prev_org["events"]
            prev_composite = prev_org.get("composite")
            prev_ts = prev_org.get("ts")
        else:
            # Legacy shape — event counts at the top level
            prev_events = prev_org
            prev_composite = None
            prev_ts = None
        delta = compute_delta(ev, prev_events) if prev_events else {}
        # Device counts go into the snapshot so the next run can show
        # "connected/disconnected since last run".
        prev_device_status = prev_org.get("device_status") or {}
        current_run_data[org_id] = {
            "events": ev,
            "composite": composite,
            "ts": int(time.time()),
            "device_status": d.get("device_status") or {},
        }

        # Compact drift summary for reports.
        drift_summary = None
        if drift_report is not None:
            # Unified list of all switches with CLI commits in the window.
            # The SLE-correlation split was removed (too many false positives);
            # we now show every drifted switch with operator + commit metadata.
            drifted_switches = []
            for sw in drift_report.switches:
                # Skip switches with no CLI commits — nothing to show
                if not sw.last_cli_commit:
                    continue
                drifted_switches.append({
                    "name": sw.name or "(unnamed)",
                    "mac": sw.mac,
                    "site_name": sw.site_name or "",
                    "commit_time": sw.last_cli_commit or "",
                    "commit_user": sw.last_cli_user or "",
                    "commit_comment": sw.last_cli_comment or "",
                    "config_diff": sw.last_cli_diff or "",
                })

            drift_summary = {
                "severity": drift_report.severity,
                "total_switches": drift_report.total_switches,
                "switches_with_drift": drift_report.switches_with_drift,
                "drift_ratio": round(drift_report.drift_ratio, 4),
                "total_cli_commits": drift_report.total_cli_commits,
                "total_netconf_commits": drift_report.total_netconf_commits,
                "drifted_switches": drifted_switches,
            }

        result = {
            "org_id": org_id, "org_name": org_name,
            # Cloud short-name — pulled from discovery so it survives into the
            # saved JSON and the rendered dashboard. Defaults to "unknown" if
            # somehow missing (legacy or pre-multi-cloud result files).
            "cloud": d.get("cloud", "unknown"),
            "num_devices": num_devices, "num_sites": num_sites,
            "num_aps": num_aps, "num_switches": num_switches,
            # Connected/disconnected counts straight from /orgs/<id>/stats.
            # Kept as a passthrough subset so reports can say "X of Y
            # connected" without re-querying. Keys vary by cloud version,
            # so consumers must treat every field as optional.
            "org_stats_summary": {
                k: v for k, v in (d.get("org_stats") or {}).items()
                if k.startswith("num_") and isinstance(v, (int, float))
            },
            "composite_score": composite, "bucket": bkt, "scores": scores,
            "marvis_analysis": ma,
            "event_counts": ev,
            "events_score_detail": events_result,
            "best_practice": bp, "delta": delta,
            "wired_sle": wired_sle,
            "site_names": d.get("site_names") or {},
            "device_status": d.get("device_status") or {},
            "device_status_prev": prev_device_status,
            "drift": drift_summary,
            "previous_composite": prev_composite,
            "previous_ts": prev_ts,
            "score_trend": (round(composite - prev_composite, 1)
                            if isinstance(prev_composite, (int, float))
                            else None),
            # Silence signals — read from discovery record (not stale locals)
            "tickets":            d.get("tickets") or {},
            "marvis_engagement":  d.get("marvis_engagement") or {},
            "webhooks":           d.get("webhooks") or {},
            "silence":            d.get("silence") or {},
            # Per-org timing for the report
            "discovery_elapsed":  d.get("discovery_elapsed"),
        }

        generate_narrative(result)
        results.append(result)

        print(f"  {bucket_emoji(bkt)} {org_name}: {composite}/100 ({bkt})")
        wired_str = f" ({wired_sle['score_pct']:.0f}%)" if wired_sle else ""
        drift_str = ""
        if drift_summary:
            drift_str = (f" [{drift_summary['switches_with_drift']}/"
                         f"{drift_summary['total_switches']} drifted, "
                         f"{drift_summary['severity']}]")
        # Compose the events portion of the per-org print line: show the
        # hybrid breakdown so it's clear how the final score got there.
        score_pre = events_result.get("score_pre_penalty", events_s)
        penalty = events_result.get("high_vol_penalty", 0)
        n_high = len(events_result.get("high_vol_event_types") or [])
        events_str = (f"Events:{events_s:.0f} "
                      f"[curve={score_pre} − penalty={penalty} "
                      f"({n_high} high-vol)]")
        print(f"     SLE:{sle_s:.0f}{wired_str} "
              f"{events_str} "
              f"Marvis:{marvis_s:.0f} "
              f"BP:{bp_s:.0f} "
              f"Drift:{drift_s:.0f}{drift_str}")

    # Save current run for delta tracking
    # Merge into the existing snapshot rather than replacing it. The daily
    # runner invokes this script once per cloud, and each invocation only
    # knows its own orgs — overwriting would erase every other cloud's
    # history. Entries untouched for 30 days (org removed from the lists)
    # are dropped so the file doesn't grow forever.
    cutoff = int(time.time()) - 30 * 86400
    merged = {k: v for k, v in (previous_data or {}).items()
              if isinstance(v, dict) and (v.get("ts") or 0) >= cutoff}
    merged.update(current_run_data)
    save_current_data(merged)

    # ── Phase 4: Output ──
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    print(f"\n{'=' * 62}")
    print(f"Total API calls this session: {rate.total_calls:,}")

    # --save branch: serialize results to a JSON file and exit. No HTML, no
    # handoff dir, no Slack output. The saved file can be combined with
    # other clouds' files via --render to produce a single dashboard.
    if args.save:
        save_path = os.path.abspath(args.save)
        save_dir = os.path.dirname(save_path)
        if save_dir and not os.path.exists(save_dir):
            os.makedirs(save_dir, exist_ok=True)
        # Wrap results with metadata so render-mode can reconstruct context.
        # api_calls is carried over so the combined dashboard can show a
        # portfolio-wide tally (summed across files at render time).
        envelope = {
            "schema": "watchdog_results_v1",
            "exported_at": datetime.now().isoformat(),
            "api_calls": rate.total_calls,
            "internal_events_used": use_internal_events,
            "results": results,
        }
        print(f"Writing {save_path}...", end="", flush=True)
        with open(save_path, "w") as f:
            json.dump(envelope, f, default=str)
        print(f" done. ({len(results)} org(s))")
        print(f"\nNext step: combine with other clouds via:")
        print(f"  python {os.path.basename(__file__)} --render {save_path} <other-cloud.json> -o combined.html")
        return

    # Default path: render HTML directly from results in this run.
    out_html = args.output or f"health_watchdog_{ts}.html"
    handoff_dir = f"handoff_{ts}"

    # Apply --min-switches to the rendered HTML. We render from a FILTERED
    # copy but keep the original `results` for the handoff package and the
    # previous-run save — those should retain everything so the threshold
    # can be changed by re-rendering later without losing data.
    if args.min_switches > 0:
        render_results = [r for r in results
                          if (r.get("num_switches") or 0) >= args.min_switches]
        hidden = len(results) - len(render_results)
        if hidden > 0:
            print(f"Filter: hiding {hidden} org(s) with fewer than "
                  f"{args.min_switches} switch(es); rendering {len(render_results)}.")
    else:
        render_results = results

    print(f"Writing {out_html}...", end="", flush=True)
    build_html_report(render_results, out_html, rate.total_calls)
    print(" done.")
    print(f"Writing handoff package to {handoff_dir}/...", end="", flush=True)
    handoff_files = build_handoff_package(results, handoff_dir)
    print(f" {len(handoff_files)} org file(s) + index.md.\n")

    # Slack output
    print("=" * 62)
    print("SLACK OUTPUT (copy/paste)")
    print("=" * 62)
    print(f"\n📊 Daily Health Watchdog — {datetime.now().strftime('%B %d, %Y')}")
    print("━" * 40)

    buckets_order = ["Critical", "Watch", "Healthy"]
    for bkt in buckets_order:
        orgs_in_bucket = [r for r in results if r["bucket"] == bkt]
        if not orgs_in_bucket:
            continue
        print(f"\n{bucket_emoji(bkt)} {bkt.upper()} ({len(orgs_in_bucket)})")
        for r in sorted(orgs_in_bucket, key=lambda x: x["composite_score"]):
            if bkt == "Healthy":
                print(f"  {r['org_name']} ({r['composite_score']})", end="")
            else:
                print(f"  {r['org_name']} — {r['composite_score']}/100 ({r['num_devices']:,} devices, {r['num_sites']} sites)")
                print(f"  → {r['narrative']}")
                bp = r.get("best_practice", {})
                vc_d = bp.get("vc_preprov_detail") or {}
                vcv = vc_preprov_view(vc_d)
                vc_str = (f", VC preprov {vcv['pct']}% ({vcv['preprov']}/{vcv['checked']} checked, "
                          f"{vcv['unchecked']} unchecked)"
                          if vcv["total"] and vcv["pct"] is not None else "")
                print(f"  → Best practice: BPDU {bp.get('bpdu_pct', 0):.0f}%, Storm {bp.get('storm_pct', 0):.0f}%, "
                      f"ProtRE {'Yes' if bp.get('protect_re') else 'No'}, "
                      f"FW {bp.get('firmware_pct', 0):.0f}%, vMAC {bp.get('vmac_pct', 0):.0f}%{vc_str}")
    if any(r["bucket"] == "Healthy" for r in results):
        print()

    print(f"\n{'━' * 40}")
    print(f"Triage: {rate.total_calls} API calls across {len(results)} orgs")
    flagged = [r["org_name"] for r in results if r["composite_score"] < 60]
    print(f"Deep dive recommended: {', '.join(flagged) if flagged else 'none'}")

    print(f"\n  Output (report): {out_html}")
    print(f"  Output (handoff): {handoff_dir}/  ({len(handoff_files)} per-org file(s) + index.md)")
    print(f"  Delta tracking:  {DATA_FILE}\n")


if __name__ == "__main__":
    main()
