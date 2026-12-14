"""
email_report.py — build the daily email (HTML + plain-text fallback).

Detail levels:
  - Critical orgs (silently suffering first): full card per org, up to
    EMAIL_DETAIL_LIMIT; the remainder go in a compact table.
  - Watch orgs: compact table.
  - Healthy: count only.

HTML uses inline styles and tables only — Outlook ignores <style> blocks
and most modern CSS.

Labels and VC math come from health_watchdog so the email always matches
the dashboard.
"""

import html
from health_watchdog import format_event_label, format_site, vc_preprov_view

SIGNALS = [("sle", "SLE"), ("events", "Events"), ("marvis", "Marvis"),
           ("best_practice", "Best pr."), ("drift", "Drift")]
METRIC_LABELS = {"switch-health-v2": "Switch health", "switch-throughput": "Throughput",
                 "switch-stc-v4": "Successful connect", "switch-bandwidth-v2": "Bandwidth"}

FONT = "font-family:Segoe UI,Helvetica,Arial,sans-serif;"
MUTED = "color:#6b7280;"
e = lambda x: html.escape(str(x if x is not None else ""))


def _color(v):
    v = v or 0
    return "#16a34a" if v >= 70 else ("#d97706" if v >= 40 else "#dc2626")


def _score(r):
    return r.get("composite_score", 0) or 0


def _is_silent(r):
    return (r.get("silence") or {}).get("tier") == "silent"


# ── Per-org facts (shared by HTML and text) ──────────────────────────────

def org_facts(r):
    """Extract the findings worth a sentence each. Returns list of
    (heading, [lines]) — empty sections are omitted."""
    facts = []
    names = r.get("site_names") or {}

    ev = (r.get("events_score_detail") or {}).get("top_events") or []
    if ev:
        facts.append(("Top events", [
            f"{format_event_label(x.get('type'))} — {int(x.get('count') or 0):,} "
            f"(sev {x.get('severity', '?')})" for x in ev[:3]]))

    wsl = r.get("wired_sle") or {}
    pairs = wsl.get("degraded_pairs") or []
    if pairs:
        lines = [f"{len(pairs)} degraded site/metric pairs "
                 f"({wsl.get('degraded_cells', len(pairs))} of {wsl.get('total_cells', '?')} cells)"]
        for f in (wsl.get("site_findings") or [])[:3]:
            m = METRIC_LABELS.get(f.get("metric"), f.get("metric"))
            val = (f.get("site_value") or 0) * 100
            cls = f.get("top_classifier")
            lines.append(f"{format_site(f.get('site_id'), names)} · {m} {val:.0f}%"
                         + (f" — {cls}" if cls else ""))
        facts.append(("Wired SLE", lines))

    bp = r.get("best_practice") or {}
    gaps = []
    for key, label in (("bpdu_pct", "BPDU guard"), ("storm_pct", "Storm control"),
                       ("protect_re_pct", "Protect-RE"), ("firmware_pct", "Firmware current"),
                       ("vmac_pct", "Virtual MAC")):
        v = bp.get(key)
        if isinstance(v, (int, float)) and v < 80:
            gaps.append(f"{label} {v:.0f}%")
    vcv = vc_preprov_view(bp.get("vc_preprov_detail"))
    if vcv["runtime"]:
        nm = ", ".join(v.get("name") or "(unnamed)" for v in vcv["non_preprov"][:3])
        more = f" +{vcv['runtime'] - 3} more" if vcv["runtime"] > 3 else ""
        gaps.append(f"{vcv['runtime']} of {vcv['checked']} VCs not preprovisioned ({nm}{more})")
    if gaps:
        facts.append(("Best-practice gaps", gaps))

    dr = r.get("drift") or {}
    if (dr.get("switches_with_drift") or 0) > 0:
        sw = [s.get("name", "?") for s in (dr.get("drifted_switches") or [])[:3]]
        facts.append(("Config drift", [
            f"{dr['switches_with_drift']} of {dr.get('total_switches', '?')} switches "
            f"changed via CLI in the last 7 days"
            + (f" ({', '.join(sw)})" if sw else "")]))

    recs = r.get("recommendations") or []
    if recs:
        facts.append(("Recommended actions", recs[:3]))
    return facts


# ── HTML ─────────────────────────────────────────────────────────────────

def _kpi(label, value, color):
    return (f'<td style="padding:10px 14px;border:1px solid #e5e7eb;border-radius:6px;'
            f'text-align:center;{FONT}">'
            f'<div style="font-size:22px;font-weight:700;color:{color};">{value}</div>'
            f'<div style="font-size:11px;{MUTED}text-transform:uppercase;">{label}</div></td>')


def _signal_row(r):
    s = r.get("scores") or {}
    cells = "".join(
        f'<td style="padding:4px 8px;text-align:center;{FONT}">'
        f'<div style="font-size:10px;{MUTED}">{lbl}</div>'
        f'<div style="font-size:14px;font-weight:700;color:{_color(s.get(k))};">'
        f'{(s.get(k) or 0):.0f}</div></td>' for k, lbl in SIGNALS)
    return f'<table cellpadding="0" cellspacing="0" style="margin:6px 0;"><tr>{cells}</tr></table>'


def _card(r):
    tags = []
    if _is_silent(r):
        tags.append('<span style="background:#fee2e2;color:#991b1b;padding:1px 6px;'
                    'border-radius:4px;font-size:11px;">🔇 Silently suffering</span>')
    sw, st = r.get("num_switches", 0) or 0, r.get("num_sites", 0) or 0
    meta = " · ".join(x for x in (r.get("cloud"),
                                  f"{sw} switch{'' if sw == 1 else 'es'}",
                                  f"{st} site{'' if st == 1 else 's'}") if x)
    body = ""
    for heading, lines in org_facts(r):
        items = "".join(f'<li style="margin:2px 0;">{e(l)}</li>' for l in lines)
        body += (f'<div style="margin-top:8px;font-size:12px;font-weight:600;">{e(heading)}</div>'
                 f'<ul style="margin:2px 0 0 18px;padding:0;font-size:13px;">{items}</ul>')
    return (
        f'<div style="border:1px solid #e5e7eb;border-left:4px solid {_color(_score(r))};'
        f'border-radius:6px;padding:12px 14px;margin:0 0 12px 0;{FONT}">'
        f'<table width="100%" cellpadding="0" cellspacing="0"><tr>'
        f'<td style="{FONT}"><div style="font-size:15px;font-weight:700;">{e(r.get("org_name"))}</div>'
        f'<div style="font-size:12px;{MUTED}">{e(meta)} {" ".join(tags)}</div></td>'
        f'<td style="text-align:right;{FONT}"><span style="font-size:26px;font-weight:700;'
        f'color:{_color(_score(r))};">{_score(r):.0f}</span></td></tr></table>'
        f'{_signal_row(r)}{body}</div>')


def _table(rows, title):
    if not rows:
        return ""
    th = f'style="text-align:left;padding:6px 8px;font-size:11px;{MUTED}border-bottom:1px solid #e5e7eb;"'
    out = [f'<h3 style="{FONT}font-size:15px;margin:22px 0 8px;">{e(title)}</h3>',
           f'<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;{FONT}font-size:13px;">'
           f'<tr><th {th}>Score</th><th {th}>Org</th><th {th}>Weakest signal</th><th {th}>Top action</th></tr>']
    for r in rows:
        k, v = min((r.get("scores") or {}).items(), key=lambda kv: kv[1], default=("?", 0))
        lbl = dict(SIGNALS).get(k, k)
        rec = (r.get("recommendations") or [""])[0]
        out.append(
            f'<tr><td style="padding:6px 8px;border-bottom:1px solid #f3f4f6;font-weight:700;'
            f'color:{_color(_score(r))};">{_score(r):.0f}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f3f4f6;">{e(r.get("org_name"))}'
            + (' 🔇' if _is_silent(r) else '') + '</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f3f4f6;">{e(lbl)} {v:.0f}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f3f4f6;{MUTED}">{e(rec[:140])}</td></tr>')
    out.append("</table>")
    return "".join(out)


def build(rows, failed, run_url, repo_url, artifact_url=None, detail_limit=15,
          hidden_small=0, min_switches=0, run_minutes=None, today=""):
    """Return (text, html, n_silent)."""
    # One org: a portfolio roll-up says nothing useful, so send a briefing
    # about that customer instead.
    if len(rows) == 1:
        return build_single(rows[0], failed, run_url, repo_url,
                            artifact_url=artifact_url, run_minutes=run_minutes,
                            today=today)

    crit = sorted([r for r in rows if r.get("bucket") == "Critical"],
                  key=lambda r: (not _is_silent(r), _score(r)))
    watch = sorted([r for r in rows if r.get("bucket") == "Watch"], key=_score)
    healthy = [r for r in rows if r.get("bucket") == "Healthy"]
    silent = [r for r in crit if _is_silent(r)]
    detailed, rest = crit[:detail_limit], crit[detail_limit:]

    # ── HTML ──
    h = [f'<div style="{FONT}max-width:760px;color:#111827;">']
    if failed:
        h.append(f'<div style="background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;'
                 f'padding:10px 12px;margin-bottom:12px;font-size:13px;">⚠️ <b>Partial run</b> — '
                 + e("; ".join(f"{c}: {m}" for c, m in failed.items())) + '</div>')
    h.append(f'<table cellpadding="0" cellspacing="6"><tr>'
             + _kpi("Silently suffering", len(silent), "#dc2626")
             + _kpi("Critical", len(crit), "#dc2626")
             + _kpi("Watch", len(watch), "#d97706")
             + _kpi("Healthy", len(healthy), "#16a34a") + '</tr></table>')
    # Direct artifact link when the workflow provides one: one click
    # downloads the dashboard for anyone signed in with repo access.
    # Falls back to the run page (artifact listed at the bottom).
    btn_url = artifact_url or run_url
    if btn_url:
        caption = ("Downloads a zip — open <b>dashboard.html</b> inside. "
                   "Requires GitHub sign-in with access to the repository."
                   if artifact_url else
                   "Download the <b>dashboard</b> artifact on the run page.")
        if artifact_url and run_url:
            caption += (f' <a href="{e(run_url)}" style="color:#6b7280;">Run details</a>')
        h.append(f'<p style="margin:14px 0;"><a href="{e(btn_url)}" style="background:#111827;'
                 f'color:#fff;text-decoration:none;padding:8px 14px;border-radius:6px;'
                 f'font-size:13px;font-weight:600;">'
                 f'{"Download dashboard" if artifact_url else "Open full dashboard"} →</a>'
                 f'<span style="font-size:12px;{MUTED}margin-left:10px;">{caption}</span></p>')
    if detailed:
        h.append(f'<h3 style="font-size:15px;margin:22px 0 8px;">Critical orgs</h3>')
        h += [_card(r) for r in detailed]
    h.append(_table(rest, f"More critical orgs ({len(rest)})"))
    h.append(_table(watch, f"Watch orgs ({len(watch)})"))
    foot = [f"{len(healthy)} healthy org(s) not listed."]
    if hidden_small:
        foot.append(f"{hidden_small} org(s) under {min_switches} switches excluded.")
    if run_minutes is not None:
        foot.append(f"Run time {run_minutes:.0f} min.")
    if repo_url:
        foot.append(f'<a href="{e(repo_url)}" style="color:#6b7280;">Repository</a>')
    h.append(f'<p style="font-size:11px;{MUTED}margin-top:24px;border-top:1px solid #e5e7eb;'
             f'padding-top:10px;">{" ".join(foot)}</p></div>')

    # ── Plain text ──
    t = []
    if failed:
        t.append("PARTIAL RUN — " + "; ".join(f"{c}: {m}" for c, m in failed.items()) + "\n")
    t.append(f"Silently suffering {len(silent)} | Critical {len(crit)} | "
             f"Watch {len(watch)} | Healthy {len(healthy)}")
    if artifact_url:
        t.append(f"Download dashboard (zip, GitHub sign-in required): {artifact_url}")
    elif run_url:
        t.append(f"Full dashboard (download the 'dashboard' artifact): {run_url}")
    for r in detailed:
        t.append("")
        t.append(f"== {r.get('org_name')} — {_score(r):.0f}"
                 + ("  [SILENTLY SUFFERING]" if _is_silent(r) else ""))
        s = r.get("scores") or {}
        t.append("   " + "  ".join(f"{lbl} {(s.get(k) or 0):.0f}" for k, lbl in SIGNALS))
        for heading, lines in org_facts(r):
            t.append(f"   {heading}:")
            t += [f"     - {l}" for l in lines]
    for title, group in ((f"More critical orgs ({len(rest)})", rest),
                         (f"Watch orgs ({len(watch)})", watch)):
        if group:
            t.append(f"\n{title}:")
            t += [f"  {_score(r):>5.1f}  {r.get('org_name')}" for r in group]
    t.append(f"\n{' '.join(x for x in foot if not x.startswith('<a'))}")
    return "\n".join(t), "".join(h), len(silent)


# ── Single-org briefing ──────────────────────────────────────────────────

BP_METRICS = [("bpdu_pct", "BPDU guard"), ("storm_pct", "Storm control"),
              ("protect_re_pct", "Protect-RE"), ("firmware_pct", "Firmware current"),
              ("vmac_pct", "Virtual MAC")]
BP_TARGET = 80


def _device_status(r):
    """Per-type counts with day-over-day deltas.

    "Total" means deployed (connected + disconnected). Devices claimed but
    never assigned to a site are counted separately as unassigned — folding
    them in would overstate the fleet by thousands for orgs holding spares.
    """
    cur, prev = r.get("device_status") or {}, r.get("device_status_prev") or {}
    st = r.get("org_stats_summary") or {}
    out = {}
    for dtype, fallback_key in (("switch", "num_switches"), ("ap", "num_aps")):
        c = dict(cur.get(dtype) or {})
        p_ = prev.get(dtype) or {}
        total = c.get("deployed")
        if total is None:      # no status split (old data, or filter ignored)
            total = c.get("inventory") or st.get(fallback_key) or r.get(fallback_key, 0) or 0
        d = {"total": total, "connected": c.get("connected"),
             "disconnected": c.get("disconnected"),
             "unassigned": c.get("unassigned"), "other": c.get("other")}
        # Deltas only where both sides are known.
        for k in ("connected", "disconnected"):
            a_, b_ = c.get(k), p_.get(k)
            d[k + "_delta"] = (a_ - b_) if None not in (a_, b_) else None
        pt = p_.get("deployed")
        d["total_delta"] = (total - pt) if None not in (total, pt) else None
        out[dtype] = d
    return out


def _since(r):
    """'since Sep 21 12:04 UTC' — the run the trend is measured against."""
    ts = r.get("previous_ts")
    if not isinstance(ts, (int, float)):
        return "since last run"
    from datetime import datetime, timezone
    return "since " + datetime.fromtimestamp(ts, timezone.utc).strftime("%b %d %H:%M UTC")


def _trend(r):
    t = r.get("score_trend")
    if t is None:
        return (" · first run", "#6b7280")
    if abs(t) < 0.5:
        return (f" · unchanged {_since(r)}", "#6b7280")
    return ((f" ▲{t:.0f} {_since(r)}", "#16a34a") if t > 0
            else (f" ▼{abs(t):.0f} {_since(r)}", "#dc2626"))


def _bp_rows(r):
    """[(label, pct, is_outlier)] including VC preprovisioning."""
    bp = r.get("best_practice") or {}
    out = [(lbl, bp.get(k), isinstance(bp.get(k), (int, float)) and bp[k] < BP_TARGET)
           for k, lbl in BP_METRICS if isinstance(bp.get(k), (int, float))]
    vcv = vc_preprov_view(bp.get("vc_preprov_detail"))
    if vcv["checked"]:
        out.append(("VC preprovisioned", vcv["pct"], vcv["pct"] < BP_TARGET))
    return out, vcv


def _event_changes(r, limit=5):
    """Event types that moved since the previous run, biggest change first."""
    d = r.get("delta") or {}
    moved = [(k, v.get("delta", 0), v.get("current", 0))
             for k, v in d.items() if v.get("delta")]
    moved.sort(key=lambda x: abs(x[1]), reverse=True)
    return moved[:limit]


def build_single(r, failed, run_url, repo_url, artifact_url=None,
                 run_minutes=None, today=""):
    devs = _device_status(r)
    trend_txt, trend_col = _trend(r)
    score, col = _score(r), _color(_score(r))
    bp_rows, vcv = _bp_rows(r)
    changes = _event_changes(r)
    wsl = r.get("wired_sle") or {}
    dr = r.get("drift") or {}
    tk = r.get("tickets") or {}
    me = r.get("marvis_engagement") or {}
    names = r.get("site_names") or {}

    h = [f'<div style="{FONT}max-width:760px;color:#111827;">']
    t = []
    if failed:
        h.append(f'<div style="background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;'
                 f'padding:10px 12px;margin-bottom:12px;font-size:13px;">⚠️ <b>Partial run</b> — '
                 + e("; ".join(f"{c}: {m}" for c, m in failed.items())) + '</div>')
        t.append("PARTIAL RUN — " + "; ".join(f"{c}: {m}" for c, m in failed.items()) + "\n")

    # Headline
    h.append(f'<div style="border-left:5px solid {col};padding:2px 0 2px 14px;margin-bottom:6px;">'
             f'<div style="font-size:20px;font-weight:700;">{e(r.get("org_name"))}</div>'
             f'<div><span style="font-size:34px;font-weight:700;color:{col};">{score:.0f}</span>'
             f'<span style="font-size:14px;{MUTED}margin-left:8px;">/100 · {e(r.get("bucket"))}</span>'
             f'<span style="font-size:13px;color:{trend_col};margin-left:8px;">{e(trend_txt)}</span></div></div>')
    t.append(f"{r.get('org_name')} — {score:.0f}/100 ({r.get('bucket')}){trend_txt}")
    if _is_silent(r):
        h.append('<div style="background:#fee2e2;color:#991b1b;padding:6px 10px;border-radius:4px;'
                 'font-size:12px;display:inline-block;margin-bottom:8px;">🔇 Silently suffering — '
                 'degraded with no support engagement</div>')
        t.append("SILENTLY SUFFERING — degraded with no support engagement")
    if r.get("narrative"):
        h.append(f'<p style="font-size:13px;margin:6px 0 14px;">{e(r["narrative"])}</p>')
        t.append(r["narrative"])

    # Fleet: deployed totals, connected/disconnected, and change since
    # the previous run.
    td = 'style="padding:6px 12px;border-bottom:1px solid #f3f4f6;text-align:right;font-size:14px;"'
    th = f'style="padding:6px 12px;font-size:11px;{MUTED}text-align:right;border-bottom:1px solid #e5e7eb;"'
    fleet_rows, split_missing, notes = [], False, []
    t.append(f"\nDevices as of {today}:")

    def _delta_html(v, good_when_positive=True):
        if not v:
            return ""
        up = v > 0
        col = "#16a34a" if (up == good_when_positive) else "#dc2626"
        return (f' <span style="font-size:11px;color:{col};">'
                f'{"▲" if up else "▼"}{abs(v):,}</span>')

    for dtype, label in (("switch", "Switches"), ("ap", "APs")):
        d = devs[dtype]
        conn, disc = d.get("connected"), d.get("disconnected")
        if conn is None:
            split_missing = True
        cell = lambda v: "—" if v is None else f"{v:,}"
        disc_style = "color:#dc2626;font-weight:700;" if disc else ""
        fleet_rows.append(
            f'<tr><td style="padding:6px 12px;border-bottom:1px solid #f3f4f6;'
            f'font-weight:600;font-size:14px;">{label}</td>'
            f'<td {td}>{d["total"]:,}{_delta_html(d.get("total_delta"))}</td>'
            f'<td {td}><span style="color:#16a34a;font-weight:700;">{cell(conn)}</span>'
            f'{_delta_html(d.get("connected_delta"))}</td>'
            f'<td {td}><span style="{disc_style}">{cell(disc)}</span>'
            f'{_delta_html(d.get("disconnected_delta"), good_when_positive=False)}</td></tr>')
        dl = lambda v: "" if not v else f" ({'+' if v > 0 else ''}{v:,} since last run)"
        t.append(f"  {label:<9} deployed {d['total']:,}{dl(d.get('total_delta'))} | "
                 f"connected {cell(conn)}{dl(d.get('connected_delta'))} | "
                 f"disconnected {cell(disc)}{dl(d.get('disconnected_delta'))}")
        if d.get("unassigned"):
            notes.append(f"{d['unassigned']:,} {label.lower()} in inventory, unassigned to a site")
    h.append(f'<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;{FONT}margin:8px 0 4px;">'
             f'<tr><th style="padding:6px 12px;border-bottom:1px solid #e5e7eb;"></th>'
             f'<th {th}>Deployed</th><th {th}>Connected</th><th {th}>Disconnected</th></tr>'
             f'{"".join(fleet_rows)}</table>'
             f'<div style="font-size:11px;{MUTED}">As of {e(today)} · {r.get("num_sites", 0):,} sites'
             + (" · " + "; ".join(e(n) for n in notes) if notes else "")
             + (" · connected/disconnected split unavailable for this run." if split_missing else "")
             + '</div>')
    t.append(f"  Sites {r.get('num_sites', 0):,}" + (" | " + "; ".join(notes) if notes else ""))

    def sec(title):
        h.append(f'<h3 style="font-size:14px;margin:20px 0 6px;border-bottom:1px solid #e5e7eb;'
                 f'padding-bottom:4px;">{e(title)}</h3>')
        t.append(f"\n{title}:")

    # Signals
    sec("Signal scores")
    h.append(_signal_row(r))
    s_ = r.get("scores") or {}
    t.append("  " + "  ".join(f"{lbl} {(s_.get(k) or 0):.0f}" for k, lbl in SIGNALS))

    # What changed
    sec(f"Changes {_since(r)}" if r.get("score_trend") is not None else "Changes since last run")
    if changes:
        for etype, diff, cur in changes:
            line = (f"{format_event_label(etype)} {'+' if diff > 0 else ''}{diff:,} "
                    f"(now {cur:,})")
            h.append(f'<div style="font-size:13px;margin:2px 0;">'
                     f'<span style="color:{"#dc2626" if diff > 0 else "#16a34a"};font-weight:600;">'
                     f'{"▲" if diff > 0 else "▼"}</span> {e(line)}</div>')
            t.append(f"  - {line}")
    else:
        msg = ("No previous run to compare against yet — trends appear from the next run."
               if r.get("score_trend") is None else "No material change in event volumes.")
        h.append(f'<div style="font-size:13px;{MUTED}">{e(msg)}</div>')
        t.append(f"  {msg}")

    # Best practice
    sec("Best practice")
    cells = "".join(
        f'<td style="padding:6px 10px;text-align:center;{FONT}">'
        f'<div style="font-size:11px;{MUTED}">{e(lbl)}</div>'
        f'<div style="font-size:15px;font-weight:700;color:{"#dc2626" if bad else "#16a34a"};">'
        f'{pct:.0f}%</div></td>' for lbl, pct, bad in bp_rows)
    h.append(f'<table cellpadding="0" cellspacing="0"><tr>{cells}</tr></table>')
    t.append("  " + "  ".join(f"{lbl} {pct:.0f}%" for lbl, pct, _ in bp_rows))
    outliers = [(lbl, pct) for lbl, pct, bad in bp_rows if bad]
    if outliers:
        worst = min(outliers, key=lambda x: x[1])
        items = "".join(f'<li>{e(lbl)} — <b>{pct:.0f}%</b> (target {BP_TARGET}%)</li>'
                        for lbl, pct in sorted(outliers, key=lambda x: x[1]))
        h.append(f'<div style="font-size:13px;margin-top:6px;"><b>Not followed:</b>'
                 f'<ul style="margin:4px 0 0 18px;padding:0;">{items}</ul>'
                 f'<div style="{MUTED}font-size:12px;margin-top:4px;">Biggest gap: '
                 f'<b>{e(worst[0])}</b> at {worst[1]:.0f}%.</div></div>')
        t.append("  Not followed: " + "; ".join(f"{l} {p:.0f}%" for l, p in outliers))
        t.append(f"  Biggest gap: {worst[0]} at {worst[1]:.0f}%")
    else:
        h.append(f'<div style="font-size:13px;{MUTED}margin-top:6px;">'
                 f'All tracked best practices at or above {BP_TARGET}%.</div>')
        t.append(f"  All tracked best practices >= {BP_TARGET}%")
    if vcv["runtime"]:
        nm = ", ".join(v.get("name") or "(unnamed)" for v in vcv["non_preprov"][:5])
        more = f" +{vcv['runtime'] - 5} more" if vcv["runtime"] > 5 else ""
        line = (f"{vcv['runtime']} of {vcv['checked']} checked VCs not preprovisioned: {nm}{more}"
                + (f" · {vcv['unchecked']} not checked" if vcv["unchecked"] else ""))
        h.append(f'<div style="font-size:13px;margin-top:6px;">{e(line)}</div>')
        t.append(f"  {line}")

    # Problem sites
    findings = [f for f in (wsl.get("site_findings") or [])][:8]
    if findings:
        sec(f"Problem sites ({len(wsl.get('degraded_pairs') or [])} degraded pairs)")
        th = f'style="text-align:left;padding:5px 8px;font-size:11px;{MUTED}border-bottom:1px solid #e5e7eb;"'
        rows_h = [f'<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;'
                  f'{FONT}font-size:13px;"><tr><th {th}>Site</th><th {th}>Metric</th>'
                  f'<th {th}>Value</th><th {th}>Root cause</th></tr>']
        for f in findings:
            m = METRIC_LABELS.get(f.get("metric"), f.get("metric"))
            val = (f.get("site_value") or 0) * 100
            cls = f.get("top_classifier") or ("—" if f.get("unavailable") else "—")
            td = 'style="padding:5px 8px;border-bottom:1px solid #f3f4f6;"'
            rows_h.append(f'<tr><td {td}>{e(format_site(f.get("site_id"), names))}</td>'
                          f'<td {td}>{e(m)}</td>'
                          f'<td {td}><b style="color:{_color(val)};">{val:.0f}%</b></td>'
                          f'<td {td}{MUTED}>{e(cls)}</td></tr>')
            t.append(f"  - {format_site(f.get('site_id'), names)} · {m} {val:.0f}% — {cls}")
        h.append("".join(rows_h) + "</table>")

    # Config drift
    if (dr.get("switches_with_drift") or 0) > 0:
        sec("Config changes (CLI, last 7 days)")
        for sw_ in (dr.get("drifted_switches") or [])[:3]:
            who = sw_.get("commit_user") or "unknown"
            when = (sw_.get("commit_time") or "")[:16].replace("T", " ")
            head = f'{sw_.get("name", "?")} — by {who} {when}'
            diff = (sw_.get("config_diff") or "").strip()
            h.append(f'<div style="font-size:13px;margin-top:6px;">{e(head)}</div>')
            if diff:
                h.append(f'<pre style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:4px;'
                         f'padding:8px;font-size:11px;overflow:auto;margin:4px 0;">'
                         f'{e(diff[:600])}</pre>')
            t.append(f"  - {head}")
        t.append(f"  ({dr['switches_with_drift']} of {dr.get('total_switches', '?')} switches)")

    # Engagement
    sec("Support engagement")
    eng = (f"Tickets: {tk.get('total', 0)} in 30d ({tk.get('open', 0)} open, "
           f"{tk.get('total_7d', 0)} in last 7d) · Marvis actions acted on: "
           f"{me.get('engagement_pct', 0) or 0:.0f}% of {me.get('total', 0)}")
    h.append(f'<div style="font-size:13px;">{e(eng)}</div>')
    t.append(f"  {eng}")
    for subj in (tk.get("top_subjects") or [])[:3]:
        h.append(f'<div style="font-size:12px;{MUTED}margin-left:10px;">• {e(subj)}</div>')
        t.append(f"    • {subj}")

    # Actions
    recs = r.get("recommendations") or []
    if recs:
        sec("Recommended actions")
        h.append('<ol style="margin:4px 0 0 18px;padding:0;font-size:13px;">'
                 + "".join(f'<li style="margin:3px 0;">{e(x)}</li>' for x in recs[:5]) + '</ol>')
        t += [f"  {i}. {x}" for i, x in enumerate(recs[:5], 1)]

    # Dashboard link
    btn_url = artifact_url or run_url
    if btn_url:
        caption = ("Downloads a zip — open <b>dashboard.html</b> inside. "
                   "Requires GitHub sign-in with access to the repository."
                   if artifact_url else "Download the <b>dashboard</b> artifact on the run page.")
        if artifact_url and run_url:
            caption += f' <a href="{e(run_url)}" style="color:#6b7280;">Run details</a>'
        h.append(f'<div style="margin:18px 0 6px;"><a href="{e(btn_url)}" style="background:#111827;'
                 f'color:#fff;text-decoration:none;padding:8px 14px;border-radius:6px;'
                 f'font-size:13px;font-weight:600;display:inline-block;">'
                 f'{"Download dashboard" if artifact_url else "Open full dashboard"} →</a></div>'
                 f'<div style="font-size:12px;{MUTED}">{caption}</div>')
        t.append(f"\nDashboard: {btn_url}")

    foot = [f"Run time {run_minutes:.0f} min." if run_minutes is not None else ""]
    if repo_url:
        foot.append(f'<a href="{e(repo_url)}" style="color:#6b7280;">Repository</a>')
    h.append(f'<p style="font-size:11px;{MUTED}margin-top:22px;border-top:1px solid #e5e7eb;'
             f'padding-top:10px;">{" ".join(x for x in foot if x)}</p></div>')
    return "\n".join(t), "".join(h), (1 if _is_silent(r) else 0)
